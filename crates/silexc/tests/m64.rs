#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::fmt::Write as _;
use wasi::temp;

#[test]
fn firewall() {
    use silex_diag::{DiagBag, FileId};
    for src in [
        "core.x fn f[const N:usize](){let x:RootCap=trap();}",
        "std.x fn f[const N:usize](){let x:Cap[Net]=trap();}",
        "std.x struct X{} impl X {fn f(let self){let x:RootCap=trap();}}",
        "std.x extern \"C\" {fn foreign();}",
        "std.x export \"C\" fn foreign(){}",
        "std.x fn f[const N:usize](){let x:WasiFd=trap();}",
        "std.x fn f[const N:usize](){let x=cap_net(root);}",
        "std.x fn f[const N:usize](){let x:ThreadHandle[u32]=trap();}",
        "std.x fn f(let c:cap Net){}",
        "std.x fn f[const N:usize]() requires cap_net(trap()) {}",
        "std.x fn f[const N:usize](){let x:MmioRegion=trap();}",
        "core.x fn f[const N:usize](){mmio_read_u32(trap());}",
        "std.x fn f[const N:usize](){gpu_launch(trap());}",
        "core.x import std.io {ByteReader};",
    ] {
        let mut d = DiagBag::new();
        let m = silex_parser::parse_module(FileId(0), &format!("module {src}"), &mut d).unwrap();
        assert!(!d.has_errors(), "{src}");
        let expected = if src.contains("extern") || src.contains("export") || src.contains("import")
        {
            silex_diag::ErrorCode::E0222_UNKNOWN_MODULE
        } else {
            silex_diag::ErrorCode::E0503_MANIFEST_CAP_DENIED
        };
        let mut modules = vec![m];
        if src.contains("import") {
            modules.push(
                silex_parser::parse_module(
                    FileId(2),
                    "module std.io pub struct ByteReader { pub off: usize }",
                    &mut d,
                )
                .unwrap(),
            );
            assert!(!d.has_errors());
        }
        let user = silex_parser::parse_module(FileId(1), "module user", &mut d).unwrap();
        assert!(
            silex_typeck::check_package_with_core(
                &[("user.sx".into(), user)],
                &modules,
                silex_typeck::BuildPolicy::default(),
                false,
                silex_ast::TargetLayout::host(),
                &mut d
            )
            .is_none()
                && d.items().iter().any(|e| e.code == expected
                    && (!src.contains("import")
                        || e.message == "invalid embedded module namespace or import")),
            "{src}"
        );
    }
    for name in ["Std.x", "std", "Core.x", "core"] {
        let d = temp();
        std::fs::write(d.0.join("m.sx"), format!("module {name}")).unwrap();
        d.run(&["check", "m.sx"], "", Some("E0506"));
    }
    for name in ["std", "StD"] {
        let mut d = DiagBag::new();
        silex_typeck::BuildPolicy::parse(
            &format!("[dependencies]\n{name}=\"vendor/pkg\""),
            FileId(0),
            &mut d,
        );
        assert!(d.has_errors());
    }
}

#[test]
fn dependency_and_owner() {
    use silex_diag::{DiagBag, FileId};
    let mut d = DiagBag::new();
    let embedded = silex_parser::parse_module(
        FileId(0),
        "module std.x pub fn answer()->u32{42u32}",
        &mut d,
    )
    .unwrap();
    let root = silex_parser::parse_module(
        FileId(1),
        "module m import std.x {answer}; fn f()->u32{answer()}",
        &mut d,
    )
    .unwrap();
    let programs = silex_typeck::check_package_with_core(
        &[("m.sx".into(), root)],
        &[embedded],
        silex_typeck::BuildPolicy::default(),
        false,
        silex_ast::TargetLayout::host(),
        &mut d,
    )
    .unwrap();
    let answer = programs
        .iter()
        .flat_map(|p| &p.mono_fns)
        .find(|f| f.name == "answer")
        .unwrap();
    assert_eq!(answer.defining_package, silex_typeck::PackageId::Core);
    let dir = temp();
    let dep = dir.0.join("vendor/b");
    std::fs::create_dir_all(&dep).unwrap();
    std::fs::write(dir.0.join("silex.toml"), "[dependencies]\nb=\"vendor/b\"").unwrap();
    std::fs::write(dep.join("silex.toml"), "").unwrap();
    std::fs::write(dep.join("lib.sx"),"module b.lib import std.io {valid_utf8}; pub fn valid(let b:Slice[u8])->bool{valid_utf8(b)}").unwrap();
    dir.source("import b.lib {valid}; fn f(let b:Slice[u8])->bool{valid(b)}");
    dir.run(&["lock", "."], "", None);
    dir.run(&["check", "--locked", "."], "", None);
    std::fs::write(dep.join("lib.sx"), "module Std.lib").unwrap();
    dir.run(&["lock", "."], "", None);
    dir.run(&["check", "--locked", "."], "", Some("E0506"));
}

fn run(src: &str) {
    let d = temp();
    d.source(src);
    for release in [false, true] {
        let mut args = vec!["build", "m.sx", "--emit=exe", "--out", "out", "--no-cache"];
        if release {
            args.push("--release");
        }
        d.run(&args, "", None);
        assert_eq!(
            std::process::Command::new(d.0.join("out/m"))
                .status()
                .unwrap()
                .code(),
            Some(0)
        );
    }
}
#[test]
fn private_arena_fields() {
    for code in [
        "var a=byte_arena_new[8](1u64); a.gen=0u64;",
        "let m=ArenaMark {offset:0usize,gen:1u64,arena_id:1u64};",
        "let s=ArenaSlice {offset:0usize,len:1usize,gen:1u64,arena_id:1u64};",
    ] {
        let d = temp();
        d.source(&format!(
            "import std.collections {{byte_arena_new,ArenaMark,ArenaSlice}}; fn f(){{{code}}}"
        ));
        d.run(&["check", "m.sx"], "", Some("E0308"));
    }
}

#[test]
fn arena_internal_invariants() {
    // Compile the same implementation in the test module to exercise unreachable states.
    let library = include_str!("../std/collections.sx")
        .strip_prefix("module std.collections")
        .unwrap();
    run(&[library, r"
fn absent(let x: Option[u8]) -> bool {
    match x { Option::Some(v) => false, Option::None => true }
}
fn main(sink root: RootCap) -> i32 {
    var a = byte_arena_new[8](1u64);
    a.offset = 2usize;
    var dst = [0u8; 2];
    let ahead = ArenaMark {
        offset: 3usize,
        gen: a.gen,
        arena_id: a.arena_id
    };
    if byte_arena_reset[8](inout a, ahead) || a.gen != 1u64 || a.offset != 2 {
        return 12i32;
    }
    let bad = ArenaSlice {
        offset: 3usize,
        len: 1usize,
        gen: a.gen,
        arena_id: a.arena_id
    };
    let long = ArenaSlice {
        offset: 1usize,
        len: 2usize,
        gen: a.gen,
        arena_id: a.arena_id
    };
    if !absent(byte_arena_get_u8[8](a, bad, 0usize)) || byte_arena_set_u8[8](inout a, long, 0usize, 0u8) {
        return 13i32;
    }
    match byte_arena_copy_out[8](a, long, inout dst[..]) {
        Option::Some(x) => return 14i32,
        Option::None => ()
    };
    a.gen = 18446744073709551615u64;
    let last = byte_arena_mark[8](a);
    if byte_arena_reset[8](inout a, last) || a.offset != 2 || a.gen != last.gen {
        return 7i32;
    }
    0i32
}"].concat());
}

#[test]
fn collections() {
    run(r"import std.collections {
    ByteArena,
    ArenaMark,
    ArenaSlice,
    byte_arena_offset, byte_arena_gen, arena_slice_len, arena_slice_offset,
    byte_arena_new,
    byte_arena_mark,
    byte_arena_reset,
    byte_arena_alloc,
    byte_arena_remaining,
    byte_arena_get_u8,
    byte_arena_set_u8,
    byte_arena_copy_in,
    byte_arena_copy_out,
    FixedDeque,
    fixed_deque_new,
    FixedMap,
    fixed_map_new,
    KeyEq
};

struct Key {
    v: u8
}

impl KeyEq for Key {
    fn key_eq(let self, let other: Self) -> bool {
        self.v == other.v
    }
}

fn absent(let x: Option[u8]) -> bool {
    match x {
        Option::Some(v) => false,
        Option::None => true
    }
}

fn is_byte(let x: Option[u8], copy want: u8) -> bool {
    match x {
        Option::Some(v) => v == want,
        Option::None => false
    }
}

fn failed(let x: Option[ArenaSlice]) -> bool {
    match x {
        Option::Some(v) => false,
        Option::None => true
    }
}

fn main(sink root: RootCap) -> i32 {
    var a = byte_arena_new[8](1u64);
    var b = byte_arena_new[8](2u64);
    let m = byte_arena_mark[8](a);
    let s = match byte_arena_alloc[8](inout a, 2usize, 1usize) {
        Option::Some(x) => x,
        Option::None => return 1i32
    };
    let t = match byte_arena_alloc[8](inout b, 2usize, 1usize) {
        Option::Some(x) => x,
        Option::None => return 2i32
    };
    let data = [5u8, 6u8];
    var dst = [0u8; 2];
    if !byte_arena_copy_in[8](inout a, s, data[..]) || !byte_arena_set_u8[8](inout a, s, 1usize, 7u8) {
        return 3i32;
    }
    let n = byte_arena_copy_out[8](a, s, inout dst[..]);
    if dst[1] != 7u8 || !absent(byte_arena_get_u8[8](a, t, 0usize)) || byte_arena_reset[8](inout b, m) {
        return 4i32;
    }
    if !failed(byte_arena_alloc[8](inout a, 1usize, 0usize)) || !failed(byte_arena_alloc[8](inout a, 1usize, 3usize)) || !failed(byte_arena_alloc[8](inout a, 7usize, 1usize)) {
        return 11i32;
    }
    if byte_arena_offset[8](a) != 2 || byte_arena_gen[8](a) != 1u64 || arena_slice_len(s) != 2 || byte_arena_copy_in[8](inout a, t, data[..]) {
        return 12i32;
    }
    let inner = byte_arena_mark[8](a);
    let u = match byte_arena_alloc[8](inout a, 4usize, 4usize) {
        Option::Some(x) => x,
        Option::None => return 5i32
    };
    if arena_slice_offset(u) != 4 || byte_arena_remaining[8](a) != 0 || !byte_arena_reset[8](inout a, inner) || byte_arena_reset[8](inout a, m) || !absent(byte_arena_get_u8[8](a, s, 0usize)) {
        return 6i32;
    }
    if byte_arena_set_u8[8](inout a, s, 0usize, 0u8) || byte_arena_copy_in[8](inout a, s, data[..]) {
        return 15i32;
    }
    match byte_arena_copy_out[8](a, s, inout dst[..]) {
        Option::Some(x) => return 16i32,
        Option::None => ()
    };
    var q = fixed_deque_new[u8, 2](0u8);
    if !(inout q).push_front(1u8) || !(inout q).push_back(2u8) || !q.is_full() || q.len() != 2 || (inout q).push_back(3u8) {
        return 8i32;
    }
    let first = q.peek_front();
    let back = (inout q).pop_back();
    let front = (inout q).pop_front();
    (inout q).clear();
    if !is_byte(first, 1u8) || !is_byte(back, 2u8) || !is_byte(front, 1u8) || !absent((inout q).pop_back()) {
        return 17i32;
    }
    var map = fixed_map_new[Key, u8, 2](Key {
        v: 0u8
    }, 0u8);
    let k = Key {
        v: 1u8
    };
    let l = Key {
        v: 2u8
    };
    if !q.is_empty() || !(inout map).insert(k, 5u8) || !(inout map).insert(l, 6u8) {
        return 9i32;
    }
    let old = (inout map).remove(k);
    if !is_byte(old, 5u8) || map.len() != 1 || !is_byte(map.get(l), 6u8) || !absent(map.get(k)) {
        return 10i32;
    }
    (inout map).clear();
    0i32
}");
}

#[test]
fn io() {
    run(r"import std.io {
    ByteRange,
    ByteReader,
    ByteWriter,
    LineScanner,
    FrameCodec,
    FrameResult,
    frame_encode,
    frame_decode
};

fn write(inout b: MutSlice[u8]) -> bool {
    var w = ByteWriter {
        buf: b[..],
        off: 0usize
    };
    let x = [9u8];
    (inout w).write_u8(3u8) && (inout w).write_be_u16(400u16) && (inout w).write_be_u32(500u32) && (inout w).write_be_u64(600u64) && (inout w).write_bytes(x[..]) && (inout w).written() == 16 && !(inout w).write_u8(1u8)
}

fn read(let b: Slice[u8]) -> Option[bool] {
    var r = ByteReader {
        buf: b,
        off: 0usize
    };
    let a = (inout r).read_u8()?;
    let c = (inout r).read_be_u16()?;
    let d = (inout r).read_be_u32()?;
    let e = (inout r).read_be_u64()?;
    let f = (inout r).read_exact_range(1usize)?;
    Option::Some(a == 3u8 && c == 400u16 && d == 500u32 && e == 600u64 && f.offset == 15 && r.remaining() == 0 && r.is_eof())
}

fn main(sink root: RootCap) -> i32 {
    var b = [0u8; 16];
    if !write(inout b[..]) {
        return 1i32;
    }
    match read(b[..]) {
        Option::Some(ok) => {
            if !ok {
                return 2i32;
            }
        },
        Option::None => return 3i32
    };
    let lines = [65u8, 13u8, 10u8, 10u8, 66u8, 67u8, 10u8];
    var s = LineScanner {
        buf: lines[..],
        off: 0usize,
        max_line_len: 1usize
    };
    let first = (inout s).next_line();
    let second = (inout s).next_line();
    match (inout s).next_line() {
        Option::Some(x) => return 4i32,
        Option::None => ()
    };
    if s.off != 4 {
        return 5i32;
    }
    var dst = [0u8; 20];
    let codec = FrameCodec {
        max_frame: 16usize
    };
    let size = frame_encode(codec, b[..], inout dst[..]);
    match frame_decode(codec, dst[..]) {
        FrameResult::Complete(p, n) => {
            if p != 4 || n != 16 {
                return 6i32;
            }
        },
        FrameResult::Invalid => return 7i32,
        FrameResult::Incomplete(k) => return 8i32
    };
    match frame_decode(codec, dst[0..6]) {
        FrameResult::Complete(p, n) => return 9i32,
        FrameResult::Invalid => return 10i32,
        FrameResult::Incomplete(k) => {
            if k != 14 {
                return 11i32;
            }
        }
    };
    dst[3] = 17u8;
    match frame_decode(codec, dst[..]) {
        FrameResult::Complete(p, n) => 12i32,
        FrameResult::Invalid => 0i32,
        FrameResult::Incomplete(k) => 13i32
    }
}");
}

fn array(b: &[u8]) -> String {
    format!(
        "[{}]",
        b.iter()
            .map(|x| format!("{x}u8"))
            .collect::<Vec<_>>()
            .join(",")
    )
}
fn cases(check: &str, inputs: &[&[u8]], expected: bool) -> String {
    let mut code = String::new();
    for (i, b) in inputs.iter().enumerate() {
        writeln!(code,
            "let case_{expected}_{i}={};if {check}(case_{expected}_{i}[..])!={expected}{{return {}i32;}}",
            array(b),
            i + 1
        ).unwrap();
    }
    code
}
#[test]
fn cbor() {
    let bad = cases(
        "cbor_validate",
        &[
            &[0x18, 5],
            &[0x19, 0, 24],
            &[0x58, 1, 0],
            &[0x9f, 0xff],
            &[0xc0, 1],
            &[0xf9, 0, 0],
            &[0xf7],
            &[0x61, 0x80],
            &[0x82, 1],
            &[0xa1, 1],
            &[1, 2],
            &[0xa2, 2, 1, 1, 1],
            &[0xa2, 1, 0, 1, 1],
            &[0xa2, 0x81, 1, 1, 0x81, 0, 2],
            &[0x1b, 1],
            &[0x81; 33].into_iter().chain([0]).collect::<Vec<_>>(),
        ],
        false,
    );
    run(&format!(
        r"import std.cbor {{
    CborWriter,
    cbor_validate
}};

fn encode(inout b: MutSlice[u8]) -> usize {{
    var w = CborWriter {{
        buf: b[..],
        off: 0usize
    }};
    let data = [65u8];
    if !(inout w).map(2usize) || !(inout w).uint(24u64) || !(inout w).array(6usize) || !(inout w).negative(256u64) || !(inout w).bytes(data[..]) || !(inout w).boolean(true) || !(inout w).boolean(false) || !(inout w).null() || !(inout w).uint(65536u64) || !(inout w).text(data[..]) || !(inout w).uint(18446744073709551615u64) {{
        return 0usize;
    }}
    w.off
}}

fn main(sink root: RootCap) -> i32 {{
    {bad}
    var b = [0u8; 64];
    let n = encode(inout b[..]);
    if n == 0 || !cbor_validate(b[0..n]) {{
        return 80i32;
    }}
    0i32
}}"
    ));
}

#[test]
fn json() {
    let nested = |n: usize| format!("{}0{}", "[".repeat(n), "]".repeat(n));
    let bad = cases(
        "valid",
        &[
            b" ",
            b"01",
            b"+1",
            b"1.",
            b"-",
            b"1e+",
            b"1 true",
            b"[1,]",
            b"{\"x\":0,}",
            b"{\"x\":}",
            b"[",
            b"\x22\x01\x22",
            b"\"\\z\"",
            br#""\ud800""#,
            br#""\udc00""#,
            br#""\ud800\u0001""#,
            b"\"\xc0\x80\"",
            b"\"\xed\xa0\x80\"",
            b"\"\xf4\x90\x80\x80\"",
            b"\"\xe2\x82\"",
            nested(33).as_bytes(),
            br#"{"x":[{"a":0,"\u0061":1}]}"#,
            r#"{"😀":0,"\ud83d\ude00":1}"#.as_bytes(),
        ],
        false,
    );
    let good = cases(
        "valid",
        &[
            br#" {"a":[true,false,null,{},-0.1e+2],"b":{"a":1}} "#,
            nested(32).as_bytes(),
        ],
        true,
    );
    let dup = array(br#"{"a":0,"\u0061":1}"#);
    let escaped = array(br#"{"\u0078":"\uD83D\uDE00","n":18446744073709551615}"#);
    run(&format!(
        r"import std.json {{
    JsonWriter,
    JsonError,
    json_validate,
    json_object_get_u64,
    json_object_get_string
}};

fn valid(let b: Slice[u8]) -> bool {{
    match json_validate(b) {{
        Result::Ok(x) => true,
        Result::Err(e) => false
    }}
}}

fn encode(inout b: MutSlice[u8]) -> usize {{
    var w = JsonWriter {{
        buf: b[..],
        off: 0usize
    }};
    let key = [120u8];
    let text = [0u8, 8u8, 9u8, 10u8, 12u8, 13u8, 34u8, 92u8];
    if !(inout w).punctuation(123u8) || !(inout w).string(key[..]) || !(inout w).punctuation(58u8) || !(inout w).string(text[..]) || !(inout w).punctuation(125u8) {{
        return 0usize;
    }}
    w.off
}}

fn main(sink root: RootCap) -> i32 {{
    {bad}
    {good}
    let dup = {dup};
    match json_validate(dup[..]) {{
        Result::Ok(x) => return 40i32,
        Result::Err(e) => {{
            match e {{
                JsonError::DuplicateKey => (),
                JsonError::Invalid => return 41i32,
                JsonError::TooLong => return 42i32,
                JsonError::TooDeep => return 43i32
            }};
        }}
    }};
    var big = [32u8; 65537];
    big[0] = 48u8;
    if valid(big[..]) {{
        return 44i32;
    }}
    let input = {escaped};
    let key = [120u8];
    let num = [110u8];
    var out = [0u8; 8];
    match json_object_get_u64(input[..], num[..]) {{
        Option::Some(x) => {{
            if x != 18446744073709551615u64 {{
                return 45i32;
            }}
        }},
        Option::None => return 46i32
    }};
    match json_object_get_string(input[..], key[..], inout out[..]) {{
        Option::Some(n) => {{
            if n != 4 || out[0] != 240u8 || out[3] != 128u8 {{
                return 47i32;
            }}
        }},
        Option::None => return 48i32
    }};
    var b = [0u8; 64];
    let n = encode(inout b[..]);
    match json_object_get_string(b[0..n], key[..], inout out[..]) {{
        Option::Some(len) => {{
            if len != 8 || out[0] != 0u8 || out[6] != 34u8 || out[7] != 92u8 {{
                return 49i32;
            }}
        }},
        Option::None => return 50i32
    }};
    0i32
}}"
    ));
}

#[test]
fn http() {
    let mut bad = vec![
        "GET / HTTP/1.1\nHost:x\r\n\r\n".to_owned(),
        "GET / HTTP/1.1\rHost:x\r\n\r\n".into(),
        "G(ET / HTTP/1.1\r\nHost:x\r\n\r\n".into(),
        "GET / HTTP/1.1\r\n\r\n".into(),
        "GET / HTTP/1.1\r\nHost: a b\r\n\r\n".into(),
        "GET / HTTP/1.1\r\nHost:a,b\r\n\r\n".into(),
        "GET /#x HTTP/1.1\r\nHost:x\r\n\r\n".into(),
    ];
    for h in [
        "Transfer-Encoding:identity",
        "trAnsFer-EncOding:",
        "Host:y",
        "Content-Length:1\r\ncontent-length:1",
        "Content-Length:+1",
        "Content-Length:",
        "Content-Length:2",
        "Content-Length:999999999999999999999",
        "X :a",
        " Foo",
        "\tFoo",
        "X(a:a",
        "X:\0",
        "X:\x7f",
        "X:\x01",
    ] {
        bad.push(format!("GET / HTTP/1.1\r\nHost:x\r\n{h}\r\n\r\nab"));
    }
    for t in [
        "x", "/a b", "/a..", "/\\", "/%2e", "/%2F", "/%5C", "/%00", "/%2E", "/\x01",
    ] {
        bad.push(format!("GET {t} HTTP/1.1\r\nHost:x\r\n\r\n"));
    }
    bad.push(format!(
        "GET / HTTP/1.1\r\nHost:x\r\n{}\r\n",
        "X:y\r\n".repeat(32)
    ));
    let bad = cases(
        "invalid",
        &bad.iter().map(String::as_bytes).collect::<Vec<_>>(),
        true,
    );
    let begin = array(b"GET /");
    let end = array(b" HTTP/1.1\r\nHost:x\r\n\r\n");
    let no_body = array(b"HTTP/1.1 204 No Content\r\nContent-Length:1\r\n\r\nX");
    let storage = array(b"hOsT:xContent-Length:1");
    let missing = array(b"HTTP/1.1 200 OK\r\n\r\nbody");
    let head = array(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nNEXT");
    let auth = array(b"X-Silex-Auth");
    let pipeline =
        array(b"POST / HTTP/1.1\r\nhOSt:x\r\nx-sileX-auth:z\r\ncOntent-Length: 1\r\n\r\nxGET");
    run(&format!(
        r"import std.http {{
    HttpResult,
    http_find_header,
    http_parse_head_response,
    Header,
    http_parse_request,
    http_parse_response,
    http_write_request,
    http_write_response
}};

fn invalid(let b: Slice[u8]) -> bool {{
    match http_parse_request(b, 1usize) {{
        HttpResult::Complete(x) => false,
        HttpResult::Incomplete => false,
        HttpResult::Invalid => true
    }}
}}

fn wrote(let n: Option[usize]) -> bool {{
    match n {{
        Option::Some(x) => true,
        Option::None => false
    }}
}}

fn main(sink root: RootCap) -> i32 {{
    {bad}
    let piped = {pipeline};
    for i in 0..piped.len - 3 {{
        match http_parse_request(piped[0..i], 1usize) {{
            HttpResult::Incomplete => (),
            HttpResult::Invalid => return 65i32,
            HttpResult::Complete(x) => return 66i32
        }};
    }}
    match http_parse_request(piped[..], 1usize) {{
        HttpResult::Incomplete => return 50i32,
        HttpResult::Invalid => return 51i32,
        HttpResult::Complete(m) => {{
            let name = {auth};
            if m.method.offset != 0 || m.method.len != 4 || m.target.offset != 5 || m.target.len != 1 || m.header_count != 3 {{
                return 67i32;
            }}
            match http_find_header(piped[..], m, name[..]) {{
                Option::None => return 68i32,
                Option::Some(h) => {{
                    if h.start != m.headers[1].start || h.end != h.colon + 2 || piped[h.colon + 1] != 122u8 {{
                        return 69i32;
                    }}
                }}
            }};
            if m.consumed != piped.len - 3 || m.header_end + 1 != m.consumed {{
                return 52i32;
            }}
        }}
    }};
    var out = [0u8; 128];
    let method = [71u8, 69u8, 84u8];
    let target = [47u8];
    let store = {storage};
    let fields = [
        Header {{
            start: 0usize,
            colon: 4usize,
            end: 6usize
        }},
        Header {{
            start: 6usize,
            colon: 20usize,
            end: 22usize
        }}
    ];
    let n = match http_write_request(
        inout out[..],
        method[..],
        target[..],
        store[..],
        fields[..],
        target[..]
    ) {{
        Option::Some(x) => x,
        Option::None => return 53i32
    }};
    match http_parse_request(out[0..n], 1usize) {{
        HttpResult::Complete(x) => (),
        HttpResult::Invalid => return 54i32,
        HttpResult::Incomplete => return 70i32
    }};
    let size = match http_write_response(
        inout out[..],
        200usize,
        method[..],
        store[..],
        fields[1..2],
        target[..]
    ) {{
        Option::Some(x) => x,
        Option::None => return 55i32
    }};
    match http_parse_response(out[0..size], 1usize) {{
        HttpResult::Complete(m) => {{
            if m.consumed != size || m.status != 200 {{
                return 56i32;
            }}
        }},
        HttpResult::Invalid => return 57i32,
        HttpResult::Incomplete => return 71i32
    }};
    let forbidden = {no_body};
    match http_parse_response(forbidden[..], 1usize) {{
        HttpResult::Complete(m) => return 62i32,
        HttpResult::Incomplete => return 72i32,
        HttpResult::Invalid => ()
    }};
    let missing = {missing};
    match http_parse_response(missing[..], 12usize) {{
        HttpResult::Invalid => (),
        HttpResult::Incomplete => return 73i32,
        HttpResult::Complete(x) => return 74i32
    }};
    let head = {head};
    match http_parse_response(head[..], 12usize) {{
        HttpResult::Incomplete => (),
        HttpResult::Invalid => return 75i32,
        HttpResult::Complete(x) => return 76i32
    }};
    match http_parse_head_response(head[..], 12usize) {{
        HttpResult::Complete(x) => {{
            if x.consumed != head.len - 4 || x.content_length != 12 || x.header_end != x.consumed {{
                return 77i32;
            }}
        }},
        HttpResult::Invalid => return 78i32,
        HttpResult::Incomplete => return 79i32
    }};
    for i in 0..13 {{
        let len = match http_write_response(inout out[..], 200usize, method[..], store[..], fields[0..0], store[0..i]) {{
            Option::Some(x) => x,
            Option::None => return 80i32
        }};
        match http_parse_response(out[0..len], 12usize) {{
            HttpResult::Complete(x) => {{
                if x.content_length != i || x.consumed != len || x.header_count != 1 {{
                    return 81i32;
                }}
            }},
            HttpResult::Invalid => return 82i32,
            HttpResult::Incomplete => return 83i32
        }};
    }};
    if wrote(http_write_response(
        inout out[..],
        204usize,
        method[..],
        store[..],
        fields[1..2],
        target[..]
    )) {{
        return 63i32;
    }}
    let inject = [47u8, 13u8, 10u8];
    if wrote(http_write_request(
        inout out[..],
        inject[..],
        target[..],
        store[..],
        fields[..],
        target[..]
    )) || wrote(http_write_request(
        inout out[..],
        method[..],
        inject[..],
        store[..],
        fields[..],
        target[..]
    )) || wrote(http_write_response(
        inout out[..],
        200usize,
        inject[..],
        store[..],
        fields[1..2],
        target[..]
    )) {{
        return 58i32;
    }}
    var corrupt = store;
    corrupt[5] = 0u8;
    if wrote(http_write_request(
        inout out[..],
        method[..],
        target[..],
        corrupt[..],
        fields[..],
        target[..]
    )) {{
        return 59i32;
    }}
    corrupt[5] = 13u8;
    corrupt[6] = 10u8;
    let one = [Header {{
        start: 0usize,
        colon: 4usize,
        end: 7usize
    }}];
    if wrote(http_write_request(
        inout out[..],
        method[..],
        target[..],
        corrupt[..],
        one[..],
        target[0..0]
    )) {{
        return 60i32;
    }}
    corrupt = store;
    corrupt[0] = 13u8;
    corrupt[1] = 10u8;
    if wrote(http_write_response(
        inout out[..],
        200usize,
        method[..],
        corrupt[..],
        fields[..],
        target[..]
    )) {{
        return 64i32;
    }}
    let begin = {begin};
    let end = {end};
    var huge = [65u8; 4120];
    for i in 0..begin.len {{
        huge[i] = begin[i];
    }}
    for i in 0..end.len {{
        huge[4088 + i] = end[i];
    }}
    if !invalid(huge[..]) {{
        return 61i32;
    }}
    for i in 0..end.len {{
        huge[4087 + i] = end[i];
    }}
    match http_parse_request(huge[..], 1usize) {{
        HttpResult::Complete(x) => (),
        HttpResult::Invalid => return 84i32,
        HttpResult::Incomplete => return 85i32
    }};
    0i32
}}"
    ));
}
