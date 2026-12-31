#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    process::Command,
};

fn execute(dir: &wasi::Temp, args: &[&str]) -> (bool, String) {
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
    (o.status.success(), msg)
}

fn invoke(dir: &wasi::Temp, args: &[&str]) -> String {
    let (status, msg) = execute(dir, args);
    assert!(status, "{args:?} {msg}");
    msg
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
    assert!((1..=LIMIT).contains(&n));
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

/// The frames that `clang` wrote to `.stack_sizes` of an x86-64 ELF object.
/// This decoder does not use the one in the compiler.
fn stack_sizes(elf: &[u8]) -> BTreeMap<String, u64> {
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
    out
}

fn linkage<'a>(ll: &'a str, name: &str) -> &'a str {
    symbol(
        ll,
        &format!("!DISubprogram(name: \"{name}\", linkageName: \""),
        "\"",
    )
}

fn llvm_body<'a>(ll: &'a str, name: &str) -> &'a str {
    let id = linkage(ll, name);
    let def = ll
        .lines()
        .find(|l| l.starts_with("define ") && l.contains(&format!("@{id}(")))
        .unwrap();
    symbol(ll, def, "\n}")
}

const SIGN: &str = "ecdsa_p384_sign_rfc6979";
const PUBLIC: &str = "ecdsa_p384_public_key";
const BARE: &str = "x86_64-unknown-none-elf";
const LIMIT: usize = 16384;

fn probe(name: &str, entry: &str) -> String {
    let (hash, call) = if name == PUBLIC {
        ("", format!("{name}(k,inout o,d)"))
    } else {
        (
            "let h:Slice[u8],",
            format!("var n=0usize;{name}(k,h,inout o,inout n,d)"),
        )
    };
    format!(
        r#"export "C" fn {entry}(let k:Slice[u8]@enclave,{hash}inout o:MutSlice[u8],let d:cap Declassify)->bool{{{call}}}
"#
    )
}

#[test]
fn stack_limits() {
    let dir = wasi::temp();
    dir.grant("\"Declassify\"");
    for name in [PUBLIC, SIGN] {
        dir.source(&format!(
            "import std.crypto.ecdsa {{{name}}};{}",
            probe(name, "probe")
        ));
        for (mode, bare) in [("--dev", false), ("--release", false), ("--release", true)] {
            let mut inspect = vec!["inspect", "m.sx", "--json"];
            let mut args = vec!["build", "m.sx", mode, "--out", "out", "--emit=obj"];
            if bare {
                inspect.extend(["--target", BARE]);
                args.extend(["--target", BARE, "--freestanding", "-g"]);
            }
            let json = invoke(&dir, &inspect);
            let root = function_stack(&json, name);
            let chain = function_stack(&json, "probe");
            let build = |n: usize| {
                let budget = format!("--max-stack-bytes={n}");
                let mut cmd = args.clone();
                cmd.push(&budget);
                execute(&dir, &cmd)
            };
            let (ok, msg) = build(LIMIT);
            assert!(ok, "{msg}");
            // The ELF verifier accounts for inlining by taking the larger of the
            // estimated and native frame at each call. Probe the exact cutoff.
            let mut total = chain;
            if bare {
                let frames = stack_sizes(&fs::read(dir.0.join("out/m.o")).unwrap());
                assert!(frames.values().all(|&n| n <= LIMIT as u64));
                eprintln!("{name} standalone ELF probe frame={} B", frames["probe"]);
                loop {
                    let (ok, msg) = build(total);
                    if ok {
                        break;
                    }
                    assert!(msg.contains("E0606_STACK_BUDGET_EXCEEDED"), "{msg}");
                    let next = symbol(&msg, " requires ", " bytes")
                        .parse::<usize>()
                        .unwrap();
                    assert!(next > total && next <= LIMIT, "{msg}");
                    total = next;
                }
            }
            let (ok, msg) = build(total - 1);
            assert!(
                !ok && msg.contains("E0606_STACK_BUDGET_EXCEEDED")
                    && msg.contains(&format!("probe -> {name}"))
                    && msg.contains(&format!("requires {total} bytes")),
                "{msg}"
            );
            eprintln!(
                "{mode} bare={bare} {name} IR root={root} B, IR with probe={chain} B, verified with probe={total} B"
            );
        }
    }
}

#[test]
fn llvm_and_elf() {
    let dir = wasi::temp();
    dir.grant("\"Declassify\"");
    let mut src = format!("import std.crypto.ecdsa {{{PUBLIC},{SIGN},ecdsa_p256_sign_rfc6979}};");
    // Give each P-384 entry two callers to retain its own .stack_sizes
    // record. The single-caller test also checks fully inlined builds.
    for (name, entry) in [
        (PUBLIC, "keygen"),
        (SIGN, "sign"),
        ("ecdsa_p256_sign_rfc6979", "p256"),
    ] {
        src.push_str(&probe(name, entry));
        if name != "ecdsa_p256_sign_rfc6979" {
            src.push_str(
                &probe(name, &format!("{entry}_again"))
                    .replace(&format!("{name}("), &format!("!{name}(")),
            );
        }
    }
    dir.source(&src);
    for bare in [false, true] {
        let mut args = vec![
            "build",
            "m.sx",
            "--release",
            "-g",
            "--emit=obj,llvm-ir",
            "--out",
            "out",
            "--max-stack-bytes=16384",
        ];
        if bare {
            args.extend(["--freestanding", "--target", BARE]);
        }
        invoke(&dir, &args);
        let ll = fs::read_to_string(dir.0.join("out/m.ll")).unwrap();
        if bare {
            let frames = stack_sizes(&fs::read(dir.0.join("out/m.o")).unwrap());
            for name in [PUBLIC, SIGN] {
                let frame = frames[linkage(&ll, name)];
                assert!((1..=LIMIT as u64).contains(&frame));
                eprintln!("{name} ELF .stack_sizes frame={frame} B");
            }
        }
        audit(&ll);
    }
}

fn audit(ll: &str) {
    let source = include_str!("../std/crypto/ecdsa.sx")
        .lines()
        .collect::<Vec<_>>();
    let select = symbol(ll, "define internal i64 @__silex_ct_select_u64(", "\n}");
    assert!(
        select.contains("and i64")
            && select.contains("or i64")
            && !select.contains("br ")
            && !select.contains("switch ")
    );
    for (caller, callee) in [
        ("ecdsa_p256_sign_rfc6979", "sign_candidate"),
        (SIGN, "sign_candidate"),
        ("sign_candidate", "base_multiple"),
        ("sign_candidate", "signature_s"),
        ("signature_s", "ct_inverse"),
        ("ct_inverse", "ct_mul"),
        ("ct_mul", "ct_reduce"),
        ("ct_add", "ct_reduce"),
        ("base_multiple", "complete_sum"),
        ("complete_sum", "difference"),
        ("difference", "ct_sub"),
    ] {
        assert!(
            llvm_body(ll, caller).contains(&format!("@{}(", linkage(ll, callee))),
            "{caller} -> {callee}"
        );
    }
    // Each row gives the audited conditional branches, minimum volatile zero
    // writes and required mask selections. Counts include compiler guards.
    for (name, branches, wipes, selects) in [
        ("low", 0, 6, 0),
        ("scalar", 12, 10, 0),
        ("octets", 11, 2, 0),
        ("nonzero", 2, 2, 0),
        ("valid_scalar", 4, 2, 0),
        ("ct_reduce", 9, 12, 1),
        ("ct_add", 5, 8, 0),
        ("ct_sub", 10, 10, 1),
        ("ct_mul", 17, 14, 0),
        ("ct_normal", 0, 1, 0),
        ("ct_inverse", 6, 6, 0),
        ("triple_field", 0, 2, 0),
        ("product", 0, 1, 0),
        ("difference", 0, 1, 0),
        ("field_sum", 0, 1, 0),
        ("sum_products", 0, 3, 0),
        ("complete_sum", 0, 30, 0),
        ("wipe_point", 9, 9, 0),
        ("to_affine", 6, 12, 0),
        ("base_multiple", 19, 4, 3),
        (PUBLIC, 5, 4, 0),
        ("public_key", 21, 28, 0),
        ("emit_integer", 24, 8, 0),
        ("signature_s", 3, 20, 0),
        ("sign_candidate", 18, 18, 0),
        ("update_v", 5, 12, 0),
        ("update_v_384", 5, 12, 0),
        ("reseed", 7, 12, 0),
        ("reseed_384", 7, 12, 0),
        ("ecdsa_p256_sign_rfc6979", 42, 68, 0),
        (SIGN, 42, 68, 0),
    ] {
        let body = llvm_body(ll, name);
        assert_eq!(
            body.matches("call i64 @__silex_ct_select_u64(").count(),
            selects,
            "{name}"
        );
        assert!(
            !body.contains("switch ") && !body.contains("indirectbr "),
            "{name}"
        );
        let zeros = body
            .lines()
            .filter(|l| {
                l.contains("@llvm.memset") && l.contains(", i8 0,") && l.contains("i1 true)")
            })
            .count();
        assert!(zeros >= wipes, "{name}: {zeros} volatile wipes");
        check_branches(ll, &source, name, body, branches);
    }
}

// Follow LLVM SSA operands back to loads and calls, including the compiler's
// bounds checks. Use the debug column to distinguish loading a private limb
// from loading its public index on the same line.
fn check_branches(ll: &str, source: &[&str], name: &str, body: &str, branches: usize) {
    let defs: BTreeMap<_, _> = body
        .lines()
        .filter_map(|l| l.trim().split_once(" = "))
        .collect();
    let mut pending: Vec<_> = body
        .lines()
        .filter_map(|l| {
            l.trim()
                .strip_prefix("br i1 ")
                .map(|s| s.split(',').next().unwrap())
        })
        .collect();
    assert_eq!(pending.len(), branches, "{name}");
    let mut seen = BTreeSet::new();
    while let Some(v) = pending.pop() {
        if !seen.insert(v) {
            continue;
        }
        let Some(line) = defs.get(v) else {
            assert!(v.starts_with("%wipe"), "{name} {v}");
            continue;
        };
        if line.starts_with("load ") || line.contains("call fastcc") {
            let id = line.split_once("!dbg ").unwrap().1;
            let meta = symbol(ll, &format!("\n{id} = !DILocation(line: "), "\n");
            let num = meta.split(',').next().unwrap().parse::<usize>().unwrap();
            let col = symbol(meta, "column: ", ",").parse::<usize>().unwrap();
            let expr = &source[num - 1][col - 1..];
            let id = expr
                .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '.')
                .next()
                .unwrap()
                .trim_end_matches('.');
            if line.contains("call fastcc") {
                assert!(
                    matches!(id, "bit" | "valid_scalar" | "nonzero" | "emit_integer"),
                    "{name} {line}"
                );
                assert!(
                    line.contains(&format!("@{}(", linkage(ll, id))),
                    "{name} {line}"
                );
            }
            let allowed = match id {
                "for" | "i" | "j" | "l" | "size" | "bits" | "m.count" | "c.size"
                | "secure_zero" => true,
                "e" | "bit" => name == "ct_inverse",
                // Only public lengths, retry control and released validity flags.
                "attempts" | "out_len" | "valid_scalar" | "out_der.len" | "digest32.len"
                | "digest48.len" => name.ends_with("_sign_rfc6979"),
                "ok" => {
                    name.ends_with("_sign_rfc6979")
                        || matches!(name, "public_key" | "reseed" | "reseed_384")
                }
                "privkey.len" | "out_sec1.len" => name.ends_with("_sign_rfc6979") || name == PUBLIC,
                // Slice bounds are machine words. The actual byte loads are i8.
                "out" | "out_sec1" | "privkey" => line.starts_with("load i64,"),
                "b" if name == "scalar" => line.starts_with("load i64,"),
                "b" | "pos" | "start" => name == "emit_integer",
                "end" | "emit_integer" | "nonzero" => name == "sign_candidate",
                "n" => matches!(name, "sign_candidate" | "reseed" | "reseed_384"),
                _ => false,
            };
            assert!(allowed, "{name} {expr} {line}");
        } else {
            pending.extend(
                line.split(|c: char| !c.is_ascii_alphanumeric() && c != '%' && c != '_')
                    .filter(|s| {
                        s.starts_with('%') && !s.starts_with("%tail") && !s.starts_with("%b")
                    }),
            );
        }
    }
}

fn bytes(b: &[u8]) -> String {
    format!(
        "[{}]",
        b.iter()
            .map(|x| format!("{x}u8"))
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn hex(s: &str) -> String {
    bytes(&decode_hex(s))
}

fn decode_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn openssl_bin() -> &'static str {
    let path = "/opt/homebrew/opt/openssl@3.5/bin/openssl";
    if std::path::Path::new(path).is_file() {
        path
    } else {
        "openssl"
    }
}

fn openssl(d: &wasi::Temp, args: &str) -> Vec<u8> {
    let o = Command::new(openssl_bin())
        .current_dir(&d.0)
        .args(args.split_whitespace())
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "{args} {}",
        String::from_utf8_lossy(&o.stderr)
    );
    o.stdout
}

const ORDER: &str = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973";

fn run(dir: &wasi::Temp, mode: &str) -> Vec<u8> {
    invoke(dir, &["build", "m.sx", mode, "--emit=exe", "--out", "out"]);
    let o = Command::new(dir.0.join("out/m"))
        .stdin(std::process::Stdio::piped())
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "{mode} {} {}",
        o.status,
        String::from_utf8_lossy(&o.stderr)
    );
    o.stdout
}

#[test]
fn vectors_and_openssl() {
    let d = wasi::temp();
    d.grant("\"Sandbox\",\"Stdio\",\"Declassify\"");
    assert!(openssl(&d, "version").starts_with(b"OpenSSL 3."));
    fs::write(d.0.join("message"), b"sample").unwrap();
    openssl(
        &d,
        "genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp384r1 -out key.pem",
    );
    let pk = openssl(&d, "pkey -in key.pem -pubout -outform DER");
    let sig = openssl(&d, "dgst -sha384 -sign key.pem message");
    d.source(&r#"
import std.crypto.ecdsa {ecdsa_p384_sign_rfc6979,ecdsa_p384_public_key,ecdsa_p384_verify_der,ecdsa_p256_sign_rfc6979};
import std.crypto.hash {sha384,sha256,ct_eq};
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);let sample=b"sample";let test=b"test";
 let pk=OPENSSL_PK;let sig=OPENSSL_SIG;
 if !ecdsa_p384_verify_der(pk[..],sample[..],sig[..]){return 1i32;}
 if ecdsa_p384_verify_der(pk[..],test[..],sig[..]){return 2i32;}
 let small:[u8;32]@enclave=P256;let h=sha256(sample[..]);let expected=PARITY;
 var der=[0u8;104];var n=0usize;
 if !ecdsa_p256_sign_rfc6979(small[..],h[..],inout der[..],inout n,d)||!ct_eq(der[..n],expected[..]){return 3i32;}
 let c=cap_stdio(root);let first=stdio_take(sink c);
 let pair=match sink first{Ok(x)=>sink x,Err(e)=>return e};
 let StdioPair{stdin,stdout}=sink pair;let _=stdin_close(sink stdin);
 var output:Stdout=sink stdout;var rc=0i32;
 for i in 0..9{
   var key:[u8;48]@enclave=PRIVATE;
   var digest=sha384(sample[..]);
   if i==1usize{digest=sha384(test[..]);}
   if i>=2usize{key=[0u8;48];key[47]=1u8;}
   if i==3usize{key[47]=0u8;key[15]=1u8;digest=[255u8;48];}
   if i==4usize{key=LAST;}
   if i==5usize{digest=ORDER;}
   if i>=6usize{digest=[0u8;48];}
   if i==7usize{digest[47]=74u8;}
   if i==8usize{digest[46]=2u8;digest[47]=152u8;}
   var point=[0u8;97];
   if !ecdsa_p384_public_key(key[..],inout point[..],d) ||
      !ecdsa_p384_sign_rfc6979(key[..],digest[..],inout der[..],inout n,d){rc=4i32;break;}
   let a=match stdout_write(inout output,point[..]){Ok(x)=>x,Err(_)=>0usize};
   let b=match stdout_write(inout output,digest[..]){Ok(x)=>x,Err(_)=>0usize};
   let e=match stdout_write(inout output,der[..n]){Ok(x)=>x,Err(_)=>0usize};
   if a!=97usize||b!=48usize||e!=n{rc=5i32;break;}
 }
 let _=stdout_close(sink output);rc
}"#.replace("OPENSSL_PK",&bytes(&pk[pk.len()-97..])).replace("OPENSSL_SIG",&bytes(&sig))
.replace("P256",&hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721"))
.replace("PARITY",&hex("3046022100EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716022100F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"))
.replace("PRIVATE",&hex("6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5"))
.replace("ORDER",&hex(ORDER)).replace("LAST",&hex(&format!("{}72",&ORDER[..94]))));
    // RFC 6979 A.2.6, SHA-384. Both scalars in both signatures require sign pads.
    let public = decode_hex(concat!(
        "04",
        "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13",
        "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720"
    ));
    let expected = [
        decode_hex(concat!(
            "3066023100",
            "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46",
            "023100",
            "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8"
        )),
        decode_hex(concat!(
            "3066023100",
            "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB",
            "023100",
            "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5"
        )),
    ];
    let gx = "04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7";
    let g = decode_hex(&format!(
        "{gx}3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"
    ));
    let neg = decode_hex(&format!(
        "{gx}c9e821b569d9d390a26167406d6d23d6070be242d765eb831625ceec4a0f473ef59f4e30e2817e6285bce2846f15f1a0"
    ));
    // OpenSSL 3 SEC1 point for the scalar 2^256.
    let upper = decode_hex(concat!(
        "04e7b3f42dcad3d10923eaf4cdedfb898d39acb8f22aaa34511af000f8cd3d0497da74bdf2bb0f6ca731efc1321a9bb0aa",
        "5a5d5c5ffc212920b18e3fba8615e7a5bbb25c8fc463e3b880a93ec7216b71d56f5911020e70a63398ca61b55e695394"
    ));
    for mode in ["--dev", "--release"] {
        let output = run(&d, mode);
        let mut rest = &output[..];
        let mut reduced = &[][..];
        for (i, want) in [&public, &public, &g, &upper, &neg, &g, &g, &g, &g]
            .iter()
            .enumerate()
        {
            let (point, tail) = rest.split_at(97);
            assert_eq!(point, want.as_slice(), "{mode} case {i}");
            let (digest, tail) = tail.split_at(48);
            let (der, tail) = tail.split_at(2 + usize::from(tail[1]));
            rest = tail;
            assert!(der.len() <= 104);
            assert_eq!(der[0], 48);
            if i < 2 {
                assert_eq!(der, expected[i]);
            }
            if i == 5 {
                reduced = der;
            }
            if i == 6 {
                assert_eq!(der, reduced);
            }
            let mut pos = 2;
            for j in 0..2 {
                assert_eq!(der[pos], 2);
                let len = usize::from(der[pos + 1]);
                pos += 2;
                assert!((1..=49).contains(&len) && der[pos] < 128);
                if der[pos] == 0 {
                    assert!(len > 1 && der[pos + 1] >= 128);
                }
                // For key 1, digest 74 trims two bytes of s and 664 trims one of r.
                if (i, j) == (7, 1) {
                    assert_eq!(len, 46);
                }
                if (i, j) == (8, 0) {
                    assert_eq!(len, 47);
                }
                pos += len;
            }
            assert_eq!(pos, der.len());
            let mut spki = decode_hex("3076301006072a8648ce3d020106052b81040022036200");
            spki.extend(point);
            for (file, data) in [
                ("public.der", spki.as_slice()),
                ("digest", digest),
                ("sig", der),
            ] {
                fs::write(d.0.join(file), data).unwrap();
            }
            openssl(
                &d,
                "pkeyutl -verify -pubin -keyform DER -inkey public.der -sigfile sig -in digest -pkeyopt digest:sha384",
            );
        }
        assert!(rest.is_empty());
    }
}

#[test]
fn failures_clear_entire_buffers() {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    d.source(&r"
import std.crypto.ecdsa {ecdsa_p384_public_key,ecdsa_p384_sign_rfc6979};
fn reject(let key:Slice[u8]@enclave,copy h:usize,copy p:usize,copy l:usize,let d:cap Declassify)->bool{
 let hash=[1u8;49];
 var pk=[170u8;98];var sig=[170u8;128];var n=777usize;
 if p!=0usize{
   if ecdsa_p384_public_key(key,inout pk[..p],d){return false;}
   for i in 0..p{if pk[i]!=0u8{return false;}}
 }
 if l!=0usize{
   if ecdsa_p384_sign_rfc6979(key,hash[..h],inout sig[..l],inout n,d)||n!=0usize{return false;}
   for i in 0..l{if sig[i]!=0u8{return false;}}
 }
 true
}

fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);
 var bad:[u8;48]@enclave=[0u8;48];
 for j in 0..4{
   if j==1usize{bad=ORDER;}
   if j==2usize{bad[47]=116u8;}
   if j==3usize{bad=[255u8;48];}
   if !reject(bad[..],48usize,97usize,128usize,d){return 1i32;}
 }
 let valid:[u8;49]@enclave=[1u8;49];
 let sizes=[32usize,47usize,49usize];let points=[65usize,96usize,98usize];
 for i in 0..3{
   if !reject(valid[..sizes[i]],48usize,97usize,104usize,d){return 2i32;}
   if !reject(valid[..48],sizes[i],points[i],104usize,d){return 3i32;}
 }
 if !reject(valid[..48],48usize,0usize,103usize,d){return 4i32;}
 0i32
}".replace("ORDER",&hex(ORDER)));
    for mode in ["--dev", "--release"] {
        run(&d, mode);
    }
}
