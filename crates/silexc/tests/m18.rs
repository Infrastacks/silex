#![forbid(unsafe_code)]
use std::{
    fmt::Write,
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

struct Case(PathBuf);
impl Case {
    fn new(source: &str) -> Self {
        static ID: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "silex-m18-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("sample.sx"), source).unwrap();
        Self(dir)
    }
    fn run(&self, args: &[&str], error: Option<&str>) -> String {
        let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&self.0)
            .args(args)
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.status.success(), error.is_none(), "{args:?} {text}");
        if let Some(e) = error {
            assert!(text.contains(e), "{text}");
        }
        text
    }
    fn execute(&self) {
        for args in [
            &["test", "sample.sx"][..],
            &["test", "sample.sx", "--release"],
        ] {
            assert!(self.run(args, None).contains("1 passed; 0 failed"));
        }
    }
    fn read(&self, file: &str) -> String {
        fs::read_to_string(self.0.join(file)).unwrap()
    }
}
impl Drop for Case {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

const COLLECTIONS: &str = r"module sample
import core.collections { FixedVec,fixed_vec_new,fixed_vec_push,fixed_vec_pop,fixed_vec_len,fixed_vec_capacity,fixed_vec_set,fixed_vec_get,fixed_vec_is_empty,fixed_vec_is_full,fixed_vec_clear };
import core.sync { SpscRing,ring_new,ring_push,ring_pop };
fn unpack(let x:Option[u32])->u32{match x{Option::Some(v)=>v,Option::None=>999u32,}}
fn vector(){
 var v=fixed_vec_new[u32,2](0u32);
 if !fixed_vec_is_empty[u32,2](v) || fixed_vec_capacity[u32,2](v)!=2 {trap();}
 if !fixed_vec_push[u32,2](inout v,7u32) || !fixed_vec_push[u32,2](inout v,8u32){trap();}
 if !fixed_vec_is_full[u32,2](v) || fixed_vec_push[u32,2](inout v,9u32){trap();}
 if !fixed_vec_set[u32,2](inout v,1,42u32) || fixed_vec_set[u32,2](inout v,2,1u32){trap();}
 if unpack(fixed_vec_get[u32,2](v,1))!=42u32 || unpack(fixed_vec_get[u32,2](v,2))!=999u32{trap();}
 if unpack(fixed_vec_pop[u32,2](inout v))!=42u32 || fixed_vec_len[u32,2](v)!=1{trap();}
 fixed_vec_clear[u32,2](inout v);
 if unpack(fixed_vec_pop[u32,2](inout v))!=999u32{trap();}
}
fn ring(){
 var r=ring_new[u32,4](0u32);
 for cycle in 0..25 {
 if unpack(ring_pop[u32,4](inout r))!=999u32{trap();}
 for i in 0..4 {if !ring_push[u32,4](inout r,(cycle*4+i) as u32){trap();}}
 if ring_push[u32,4](inout r,1000u32){trap();}
 for i in 0..4 {if unpack(ring_pop[u32,4](inout r))!=((cycle*4+i) as u32){trap();}}
 }
}
";
#[test]
fn collections() {
    Case::new(&format!(
        "{COLLECTIONS}test \"collections\" {{vector();ring();}}"
    ))
    .execute();
}

#[test]
fn codecs() {
    let mut imports = Vec::new();
    let mut body = String::new();
    for bits in [16, 32, 64] {
        for order in ["le", "be"] {
            let n = format!("{order}_u{bits}");
            imports.extend([format!("read_{n}"), format!("write_{n}")]);
            let width = bits / 8;
            let index = if order == "le" { 1 } else { width };
            write!(
                body,
                r"
 var b{n}=[0u8;{}];
 let m{n}:MutSlice[u8]=b{n}[..];
 if !write_{n}(inout m{n},1,258u{bits}) || write_{n}(inout m{n},2,1u{bits}){{trap();}}
 if b{n}[{index}]!=2u8{{trap();}}
 let x{n}=match read_{n}(b{n}[..],1){{Option::Some(v)=>v,Option::None=>0u{bits},}};
 if x{n}!=258u{bits}{{trap();}}
 match read_{n}(b{n}[..],18446744073709551615usize){{Option::Some(v)=>trap(),Option::None=>(),}};
 ",
                width + 1
            )
            .unwrap();
        }
    }
    Case::new(&format!(
        "module sample import core.bytes {{{}}}; test \"codecs\" {{{body}}}",
        imports.join(",")
    ))
    .execute();
}

fn bytes(hex: &str) -> String {
    hex.as_bytes()
        .chunks_exact(2)
        .map(|p| format!("0x{}u8", std::str::from_utf8(p).unwrap()))
        .collect::<Vec<_>>()
        .join(",")
}
#[test]
fn known_answers() {
    let mut source = String::from(
        r#"module sample
import core.hash {Hasher,Sha256,sha256_new,sha256,sha256_enclave};
fn hash_with[H:Hasher](inout state:H,let a:Slice[u8],let b:Slice[u8])->[u8;H::DIGEST_LEN]{
 H::update(inout state,a);H::update(inout state,b);H::finish(inout state)
}
test "FIPS 180-4" {
"#,
    );
    for (i, (input, expected)) in [
        (
            "",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            "abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
        (
            &"a".repeat(55),
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
        ),
        (
            &"a".repeat(63),
            "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34",
        ),
        (
            &"a".repeat(64),
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
        ),
        (
            &"a".repeat(100),
            "2816597888e4a0d3a36b82b83316ab32680eb8f00f8cd3b904d681246d285a0e",
        ),
        (
            &"a".repeat(128),
            "6836cf13bac400e9105071cd6af47084dfacad4e5e302c94bfed24e013afb73e",
        ),
    ]
    .iter()
    .enumerate()
    {
        let split = input.len() / 2;
        write!(
            source,
            r#"
 let input{i}=b"{input}";
 let expected{i}=[{}];
 let one{i}=sha256(input{i}[..]);
 let private{i}:[u8;32]@enclave=sha256_enclave(input{i}[..]);
 var state{i}=sha256_new();
 let streamed{i}=hash_with[Sha256](inout state{i},input{i}[0..{split}],input{i}[{split}..{}]);
 for j in 0..32 {{
 if one{i}[j]!=expected{i}[j] || streamed{i}[j]!=expected{i}[j] {{trap();}}
 if private{i}[j]!=expected{i}[j]{{trap();}}
 }}
 "#,
            bytes(expected),
            input.len()
        )
        .unwrap();
    }
    source.push('}');
    Case::new(&source).execute();
}

#[test]
fn wal() {
    let source = include_str!("../../../benchmarks/systems/wal_merkle.sx");
    let root = bytes("d3e81f198d6bd3782d1941172c89e49721d8f5e33cc709d4f6ba3f54b9e35f82");
    Case::new(&format!(
        r#"{source}
 test "tree" {{
 var header=[87u8,65u8,76u8,49u8,7u8,0u8,0u8,0u8,{root}];
 var data=[0u8;32];
 for i in 0..32 {{data[i]=i as u8;}}
 if verify_tree(header[..],data[..],7u32)!=1u8{{trap();}}
 data[25]=0u8;
 if verify_tree(header[..],data[..],7u32)!=0u8{{trap();}}
 data[25]=25u8;
 header[39]=0u8;
 if verify_tree(header[..],data[..],7u32)!=0u8{{trap();}}
 }}"#
    ))
    .execute();
}

#[test]
fn bare_metal() {
    let case = Case::new(
        r"module sample
 import core.hash {sha256,sha256_enclave};
 import core.bytes {read_be_u64,write_le_u32_enclave};
 import core.collections {fixed_vec_new,fixed_vec_push};
 import core.sync {ring_new,ring_push,ring_pop};
 fn digest(let data:Slice[u8])->[u8;32]{sha256(data)}
 fn private_digest(let data:Slice[u8]@enclave)->[u8;32]@enclave{sha256_enclave(data)}
 fn codec(let data:Slice[u8])->Option[u64]{read_be_u64(data,1)}
 fn write(inout data:MutSlice[u8]@enclave)->bool@enclave{write_le_u32_enclave(inout data,0,123u32)}
 fn vector(){var v=fixed_vec_new[u32,4](0u32);fixed_vec_push[u32,4](inout v,1u32);}
 fn ring(){var r=ring_new[u32,4](0u32);ring_push[u32,4](inout r,1u32);ring_pop[u32,4](inout r);}
 ",
    );
    for target in [
        "riscv32imac-unknown-none-elf",
        "thumbv7em-none-eabihf",
        "aarch64-apple-darwin",
        "x86_64-unknown-linux-gnu",
    ] {
        let emit = if target.starts_with("thumb")
            && Command::new("clang")
                .args([
                    "--target=thumbv7em-none-eabihf",
                    "-ffreestanding",
                    "-c",
                    "-x",
                    "c",
                    "/dev/null",
                    "-o",
                    "-",
                ])
                .output()
                .unwrap()
                .status
                .success()
        {
            "--emit=obj,llvm-ir"
        } else {
            "--emit=llvm-ir"
        };
        case.run(
            &[
                "build",
                "sample.sx",
                "--release",
                "--freestanding",
                "--target",
                target,
                emit,
            ],
            None,
        );
        let ir = case.read("sample.ll");
        assert!(ir.contains("load atomic i32") && ir.contains("acquire") && ir.contains("release"));
        if emit.contains("obj") {
            assert!(case.0.join("sample.o").metadata().unwrap().len() > 0);
        }
    }
}

#[test]
fn zeroize() {
    let case = Case::new(
        "module sample import core.collections {FixedVec,fixed_vec_new,fixed_vec_push_enclave}; fn f(let flag:bool){var v:FixedVec[u64,4]@enclave=fixed_vec_new[u64,4](0u64);fixed_vec_push_enclave[u64,4](inout v,1u64);if flag{trap();}}",
    );
    case.run(
        &["build", "sample.sx", "--release", "--emit=ir,llvm-ir"],
        None,
    );
    assert_eq!(
        case.read("sample.sx.ir")
            .lines()
            .filter(|l| l.contains("VolatileZeroize") && l.contains("len: 40 "))
            .count(),
        2
    );
    assert_eq!(
        case.read("sample.ll")
            .lines()
            .filter(|l| l.contains("@llvm.memset") && l.contains("i64 40, i1 true"))
            .count(),
        2
    );
}

#[test]
fn ring_rejections() {
    Case::new("module sample import core.sync {SpscRing}; struct Wrap[T]{value:T} fn user(let x:Wrap[SpscRing[u32,4]]){}").run(&["check","sample.sx"],None);
    // Regression check (M-1): ordinary generic structs holding an atomic and a non-Copy array remain valid.
    Case::new("module sample struct Stats[T]{gen:AtomicU32,per:[T;2]} fn f(let s:Stats[AtomicU32]){}")
        .run(&["check", "sample.sx"], None);
    for n in [0u64, 1, 3, 4_294_967_296] {
        Case::new(&format!(
            "module sample import core.sync {{SpscRing}}; fn f(let x:SpscRing[u8,{n}]){{}}"
        ))
        .run(&["check", "sample.sx"], Some("E0803"));
    }
    for (defs, ty, code) in [
        ("", "u32@enclave", "E0110"),
        ("struct Secret {x:u32@enclave}", "Secret", "E0401"),
        (
            "struct Inner {x:u32} struct Outer {y:[Inner;2]@enclave}",
            "Outer",
            "E0401",
        ),
        ("struct Inner {x:u32@dma_shared}", "[Inner;2]", "E0401"),
        ("struct Inner {x:u32@gpu}", "Inner", "E0401"),
        ("linear struct Token {x:u32}", "Token", "E0310"),
    ] {
        Case::new(&format!(
            "module sample import core.sync {{SpscRing}}; {defs} fn f(let x:SpscRing[{ty},4]){{}}"
        ))
        .run(&["check", "sample.sx"], Some(code));
    }
    // Constructing SpscRing with a non-Copy element (AtomicU32) fails via `copy fill: T`.
    Case::new("module sample import core.sync {ring_new}; fn f(){let r=ring_new[AtomicU32,4](atomic_u32_new(0u32));}")
        .run(&["check", "sample.sx"], Some("E0213"));
}

#[test]
fn fmt_struct_where_roundtrip_and_sim_release_rejected() {
    let case = Case::new(
        "module   sample\n\nstruct   Bounded[T,const N:usize]   where   N>=2&&N<=16{\nitems:[T;N],\n}\n",
    );
    case.run(&["fmt", "sample.sx"], None);
    case.run(&["fmt", "--check", "sample.sx"], None);
    let formatted = case.read("sample.sx");
    assert!(formatted.contains("where N >= 2 && N <= 16"));

    let sim_case = Case::new("module sample test \"t\" {}");
    sim_case.run(&["test", "sample.sx", "--release", "--gpu=sim"], Some("E0604"));
}

#[test]
fn namespace_and_package() {
    for name in ["core", "CORE", "Core.hash", "core.custom", "core.hash"] {
        let case = Case::new(&format!("module {name}"));
        case.run(
            &["check", "sample.sx"],
            Some("reserved core module namespace"),
        );
        fs::write(case.0.join("silex.toml"), "").unwrap();
        case.run(&["check", "."], Some("reserved core module namespace"));
    }
    let case = Case::new(
        r#"module sample import core.hash {sha256}; import other {first};
 test "one" {let data=b"abc";let d=sha256(data[..]);if first(data[..])!=d[0]{trap();}}"#,
    );
    fs::write(case.0.join("silex.toml"), "").unwrap();
    fs::write(
        case.0.join("other.sx"),
        "module other import core.hash {sha256}; pub fn first(let data:Slice[u8])->u8{let d=sha256(data);d[0]}",
    ).unwrap();
    for args in [&["test", "."][..], &["test", "silex.toml", "--release"]] {
        assert!(case.run(args, None).contains("1 passed; 0 failed"));
    }
}

#[test]
fn firewall() {
    use silex_diag::{DiagBag, FileId};
    use silex_typeck::{BuildPolicy, check_package_with_core};
    for src in [
        include_str!("../core/collections.sx"),
        include_str!("../core/sync.sx"),
        include_str!("../core/bytes.sx"),
        include_str!("../core/hash.sx"),
    ] {
        assert!(!src.contains("\"C\""));
    }
    for item in [
        "extern \"C\" {fn foreign();}",
        "export \"C\" fn exported(){}",
        "type Network=cap Net; fn restricted[T](let c:Network,let x:T){}",
        "fn restricted[T](let c:cap Net,let x:T){}",
        "trait A {fn restricted(let x:Self,let c:cap Net);}",
        "test \"never run\" {trap();}",
    ] {
        let mut d = DiagBag::new();
        let m = silex_parser::parse_module(FileId(0), &format!("module core.extra {item}"), &mut d)
            .unwrap();
        let user =
            silex_parser::parse_module(FileId(1), "module user test \"only\" {}", &mut d).unwrap();
        let mut policy = BuildPolicy::default();
        policy.capabilities.insert(silex_ast::CapKind::Net);
        let result = check_package_with_core(
            &[("user.sx".into(), user)],
            &[m],
            policy,
            true,
            silex_ast::TargetLayout::host(),
            &mut d,
        );
        if item.starts_with("test") {
            let programs = result.unwrap();
            assert_eq!(programs.len(), 1);
            assert_eq!(programs[0].test_exports.len(), 1);
        } else {
            assert!(result.is_none() && d.has_errors());
        }
    }
}

#[test]
fn shared_budget() {
    // 4096 distinct user-only specializations fit exactly. Length[4] consumes one more.
    let mut body = String::from("struct Slot[const N:usize]{x:u8} ");
    for i in 0..4096 {
        write!(body, "fn f{i}(let s:Slot[{i}]){{}}").unwrap();
    }
    Case::new(&format!("module sample {body}")).run(&["check", "sample.sx"], None);
    Case::new(&format!(
        "module sample import core.collections {{FixedVec}}; {body} fn extra(let v:FixedVec[u8,4]){{}}"
    )).run(&["check","sample.sx"],Some("E0805"));
}

#[test]
fn constraint_node_budget() {
    let bound = vec!["N < 1000"; 40].join(" && ");
    let mut source = format!("module sample struct Slot[const N:usize] where {bound} {{x:u8}} ");
    for i in 0..450 {
        write!(source, "fn f{i}(let s:Slot[{i}]){{}}").unwrap();
    }
    Case::new(&source).run(&["check", "sample.sx"], Some("E0805"));
}

#[test]
fn counter_overflow() {
    // Compile the unchanged implementation in a local module so the test can seed private counters.
    let source = include_str!("../core/sync.sx").replacen("module core.sync", "module sample", 1);
    Case::new(&format!(
        r#"{source}
 test "counter overflow" {{
 var r=ring_new[u32,2](0u32);
 atomic_store(r.head,4294967295u32,Relaxed);
 atomic_store(r.tail,4294967295u32,Relaxed);
 if !ring_push[u32,2](inout r,11u32) || !ring_push[u32,2](inout r,22u32) {{trap();}}
 if ring_push[u32,2](inout r,33u32) {{trap();}}
 for i in 0..2 {{
 let x=match ring_pop[u32,2](inout r){{Option::Some(v)=>v,Option::None=>0u32,}};
 if x!=(11u32+11u32*(i as u32)){{trap();}}
 }}
 match ring_pop[u32,2](inout r){{Option::Some(v)=>trap(),Option::None=>(),}};
 }}"#
    ))
    .execute();
}

#[test]
fn generic_authority_uses_declaring_module() {
    use silex_diag::{DiagBag, ErrorCode, FileId};
    let mut d = DiagBag::new();
    // A diverging initializer leaves a capability local in concrete HIR without
    // putting a capability in the function signature or forging a live token.
    let core = silex_parser::parse_module(
        FileId(0),
        "module core.extra pub fn restricted[T](let x:T){let c:cap Net=loop{};}",
        &mut d,
    )
    .unwrap();
    let user = silex_parser::parse_module(
        FileId(1),
        "module user import core.extra {restricted}; fn f(let c:cap Net){restricted(1u32);}",
        &mut d,
    )
    .unwrap();
    let mut policy = silex_typeck::BuildPolicy::default();
    policy.capabilities.insert(silex_ast::CapKind::Net);
    assert!(
        silex_typeck::check_package_with_core(
            &[("user.sx".into(), user)],
            &[core],
            policy,
            false,
            silex_ast::TargetLayout::host(),
            &mut d
        )
        .is_none()
    );
    assert_eq!(d.items().len(), 1, "{:?}", d.items());
    assert_eq!(d.items()[0].code, ErrorCode::E0503_MANIFEST_CAP_DENIED);
}

#[test]
fn enclave_codec() {
    Case::new(
        r#"module sample
import core.bytes {write_be_u64_enclave,read_be_u64_enclave};
test "codec" {
var a:[u8;8]@enclave=[0u8;8];
let m:MutSlice[u8]@enclave=a[..];
if !write_be_u64_enclave(inout m,0,123u64){trap();}
let x:u64@enclave=match read_be_u64_enclave(a[..],0){Option::Some(v)=>v,Option::None=>0u64,};
if x!=123u64{trap();}
}
"#,
    )
    .execute();
}
