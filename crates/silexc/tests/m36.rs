#![forbid(unsafe_code)]
use silex_diag::{DiagBag, FileId};
use std::{fs, path::PathBuf, process::Command};

fn check(sources: &[&str], error: Option<&str>) {
    let mut d = DiagBag::new();
    let modules: Vec<_> = sources
        .iter()
        .enumerate()
        .filter_map(|(i, s)| {
            let m = silex_parser::parse_module(FileId(i.try_into().unwrap()), s, &mut d)?;
            Some((format!("{}.sx", m.path[0].name), m))
        })
        .collect();
    let ok = !d.has_errors()
        && silex_typeck::check_package_with_policy(
            &modules,
            silex_typeck::BuildPolicy::default(),
            false,
            &mut d,
        )
        .is_some_and(|ps| {
            ps.iter()
                .all(|p| silex_refine::verify_program(p, &mut d).is_some())
        });
    assert_eq!(ok, error.is_none(), "{sources:?}: {:?}", d.items());
    if let Some(code) = error {
        assert!(
            d.items()
                .iter()
                .any(|x| format!("{:?}", x.code).starts_with(code)),
            "{sources:?}: {:?}",
            d.items()
        );
    }
}
const BIN: &str = env!("CARGO_BIN_EXE_silexc");
fn temp(name: &str) -> PathBuf {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../target/m36-{name}-{}", std::process::id()));
    fs::create_dir_all(&p).unwrap();
    p
}
fn run(cmd: &mut Command) {
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{cmd:?}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
fn both(name: &str, src: &str) {
    let formatted = silex_fmt::format_source(src, FileId(0)).unwrap();
    assert_eq!(
        formatted,
        silex_fmt::format_source(&formatted, FileId(0)).unwrap()
    );
    let dir = temp(name);
    fs::write(dir.join("m.sx"), formatted).unwrap();
    for profile in [None, Some("--release")] {
        run(Command::new(BIN)
            .current_dir(&dir)
            .args(["test", "m.sx"])
            .args(profile));
    }
    fs::remove_dir_all(dir).unwrap();
}
#[test]
fn methods() {
    both(
        "methods",
        r#"module m
const WIDTH:usize=3;
struct C[T]{n:T}
impl[T] C[T]{
 fn relay[U,V](let self,copy x:U)->U{Self::map_with(self,x)}
 fn mix[U,const K:usize](let self,copy x:U)->[U;K]{[x;K]}
 fn map_with[U](let self,copy x:U)->U{x}
 fn read_exact[const N:usize](inout self)->[u8;N]{[3u8;N]}
 fn take[U](sink self,copy x:U)->U{x}
 fn consume(sink self)->T{self.n}
 fn same(let self)->u32{2u32}
}
trait B{fn same(let self)->u32{6u32} fn other(let self)->u32{self.same()}}
impl B for C[u32]{}
trait A{fn consume(sink self)->u32;fn via_sink(sink self)->u32{(sink self).consume()} fn same(let self)->u32;fn via(let self)->u32{self.same()}}
impl A for C[u32]{fn consume(sink self)->u32{9u32} fn same(let self)->u32{1u32}}
fn make()->C[u32]{C[u32]{n:4u32}}
test "methods" {
 var c=make();
 if c.map_with[u32](5u32)!=5u32||c.other()!=6u32||c.via()!=1u32||c.same()!=2u32{trap();}
 if make().via_sink()!=9u32||c.relay[u32,u8](2u32)!=2u32{trap();}
 let mixed=c.mix[u32,WIDTH](7u32);
 if mixed[2]!=7u32{trap();}
 let a=(inout c).read_exact[3]();
 if a[2]!=3u8||(sink c).take[u32](7u32)!=7u32{trap();}
 if make().consume()!=4u32|| (C[u32]{n:8u32}).consume()!=8u32{trap();}
}
"#,
    );
}
#[test]
fn rejects() {
    check(
        &[
            "module a pub struct C{}",
            "module b import a {C}; impl C{fn m[U](let self){}}",
        ],
        Some("E0226"),
    );
    check(
        &[
            "module a pub struct C{}",
            "module b import a {C}; type Local=C; impl Local{}",
        ],
        Some("E0226"),
    );
    for (body, code) in [
        ("struct C[T]{} impl[T] C[T]{fn f[T](let self){}}", "E0228"),
        (
            "struct C{} impl C{fn f[T](let self){}} fn g(let c:C){c.f[u8,u8]();}",
            "E0202",
        ),
        (
            "struct C{} impl C{fn f[const N:usize](let self){}} fn g(let c:C){c.f[u8]();}",
            "E0202",
        ),
        (
            "struct C{} trait A{} impl C{fn f[T:A](let self){}} fn g(let c:C){c.f[u8]();}",
            "E0228",
        ),
        ("struct C{} type X=C; impl X{}", "E0226"),
        ("impl (u8,u8){}", "E0226"),
        (
            "struct C{} impl C{fn use_value[T](let self,copy x:T){}} linear struct L{n:u32} fn f(){let c=C{};c.use_value[L](L{n:1u32});}",
            "E0213",
        ),
        (
            "@scoped struct V{b:Slice[u8]} impl V{fn take(sink self,inout x:[u8;2]){x[0]=self.b[0];}} fn f(){var b=[0u8;2];V{b:b[..]}.take(inout b);}",
            "E0203",
        ),
        (
            "linear struct L{n:u32} impl L{fn take(sink self){let L{n}=sink self;}} fn f(){let l=L{n:0u32};(sink l).take();(sink l).take();}",
            "E0302",
        ),
        (
            "@scoped struct V{b:Slice[u8]} impl V{fn leak(sink self)->V{sink self}} fn f()->V{let b=[0u8;2];V{b:b[..]}.leak()}",
            "E0201",
        ),
        (
            "struct C{} impl C{fn f[U,V](let self){Self::g(self);} fn g[const K:usize](let self){}}",
            "E0202",
        ),
        (
            "struct C{} impl C{fn f[const K:usize](let self){}} fn g(let c:C){c.f[1,2]();}",
            "E0202",
        ),
    ] {
        check(&[&format!("module m {body}")], Some(code));
    }
    for expr in ["c", "{c}", "x.c", "a[0]"] {
        check(
            &[&format!(
                "module m struct C{{}} struct X{{c:C}} impl C{{fn take(sink self){{}}}} fn f(let c:C,let x:X,let a:[C;1]){{({expr}).take();}}"
            )],
            Some("E0112"),
        );
    }
}
#[test]
fn library() {
    both(
        "core",
        r#"module m
import core.codec {Reader,Writer};
import core.ring {RingBuf};
fn encode(inout b:[u8;8])->Result[(),u32]{
 var w=Writer{buf:b[..],off:0usize};
 (inout w).write_u8(9u8)?;
 (inout w).write_u32_le(12345u32)?;
 (inout w).write_exact[3]([1u8,2u8,3u8])?;
 if (inout w).remaining()!=0{trap();}
 (inout w).write_u8(0u8)
}
fn decode(let b:Slice[u8])->Result[u32,u32]{
 var r=Reader{buf:b,off:0usize};
 let x=(inout r).read_u8()?;
 let y=(inout r).read_u32_le()?;
 let z=(inout r).read_exact[3]()?;
 if x!=9u8||z[2]!=3u8||r.remaining()!=0{trap();}
 Result::Ok(y)
}
test "library" {
 var b=[0u8;8];
 match encode(inout b){Result::Ok(v)=>trap(),Result::Err(e)=>if e!=1u32{trap()}};
 match decode(b[..]){Result::Ok(v)=>if v!=12345u32{trap()},Result::Err(e)=>trap()};
 var reader=Reader{buf:b[..],off:0usize};
 match (inout reader).read_u64_le(){Result::Ok(v)=>if v!=0x0302010000303909u64{trap()},Result::Err(e)=>trap()};
 match (inout reader).read_exact[1](){Result::Ok(v)=>trap(),Result::Err(e)=>if e!=1u32||reader.off!=8{trap()}};
 var q=RingBuf[u32,2]::new(0u32);
 if !q.is_empty()||!(inout q).push(4u32)||!(inout q).push(5u32)||!q.is_full()||(inout q).push(6u32){trap();}
 match (inout q).pop(){Option::Some(v)=>if v!=4u32{trap()},Option::None=>trap()};
 if !(inout q).push(6u32)||q.len()!=2{trap();}
 match (inout q).pop(){Option::Some(v)=>if v!=5u32{trap()},Option::None=>trap()};
 match (inout q).pop(){Option::Some(v)=>if v!=6u32{trap()},Option::None=>trap()};
}
"#,
    );
}

#[test]
fn budget() {
    use std::fmt::Write;
    let mut src = String::from(
        "module m struct C{} impl C{fn at[const K:usize](let self)->usize{K}} fn f(let c:C){",
    );
    for i in 0..4100 {
        write!(src, "c.at[{i}]();").unwrap();
    }
    src.push('}');
    check(&[&src], Some("E0805"));
}

#[test]
fn receiver_selects_const_template() {
    let src = r"module m
    trait Marker[const N:usize]{}
    struct C{}
    struct D{}
    impl Marker[2] for C{}
    impl C{fn value[T:Marker[K],const K:usize](let self,let x:T)->usize{K}}
    impl D{fn value[const K:usize](let self)->usize{K}}
    fn f(let c:C,let d:D)->usize{c.value[C,2](c)+d.value[4]()}
    ";
    check(&[src], None);
    check(&[&src.replace("value[C,2]", "value[C,3]")], Some("E0228"));
}

#[test]
fn constraints_after_retry() {
    for src in [
        "module m import core.sync {ring_new,SpscRing}; struct C{} impl C{fn go[const K:usize](let self){let r=ring_new[u32,K](0u32);}} fn f(let c:C){let warm=ring_new[u32,4](0u32);c.go[3]();}",
        "module m import core.ring {RingBuf}; fn f(){let q=RingBuf[u32,0]::new(0u32);}",
    ] {
        let dir = temp("constraint");
        fs::write(dir.join("m.sx"), src).unwrap();
        let out = Command::new(BIN)
            .current_dir(&dir)
            .args(["check", "m.sx"])
            .output()
            .unwrap();
        let msg = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && msg.contains("E0803"),
            "{src}: {msg}"
        );
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn associated_constants_after_retry() {
    both(
        "assoc",
        r#"module m
trait Size{const N:usize;}
struct B[const K:usize]{}
impl[const K:usize] Size for B[K]{const N:usize=K;}
struct C{}
impl C{fn n[const K:usize](let self)->usize{B[K]::N}}
test "values"{let warm=B[5]::N;let c=C{};if warm!=5usize||c.n[9]()!=9usize{trap();}}
"#,
    );
}

#[test]
fn default_receivers() {
    both(
        "default",
        r#"module m
struct C{v:u32}
impl C{fn eq(let self,let o:Self)->bool{false}}
trait A{fn eq(let self,let o:Self)->bool;fn other(let self,let o:Self)->bool{o.eq(self)} fn alias(let self,let o:Self)->bool{let s=self;s.eq(o)}}
impl A for C{fn eq(let self,let o:Self)->bool{self.v==o.v}}
test "dispatch"{let c=C{v:1u32};if !c.other(c)|| !c.alias(c)||c.eq(c){trap();}}
"#,
    );
}
#[test]
fn associated_calls() {
    both(
        "associated",
        r#"module m
struct C{}
impl C{
 fn zeros[const K:usize]()->[u8;K]{[0u8;K]}
 fn read_exact[const K:usize](inout self)->usize{K}
 fn read(inout self)->usize{Self::read_exact[4](inout self)}
 fn id[T](copy x:T)->T{x}
}
test "calls"{var c=C{};let z=C::zeros[4]();if z[3]!=0u8||(inout c).read()!=4usize||C::id[u32](1u32)!=1u32{trap();}}
"#,
    );
}

#[test]
fn invalid_declarations() {
    for body in [
        "struct C{} impl C{fn f[C](let self){}}",
        "struct C[T]{} impl[T] C[T]{fn f[const T:usize](let self){}}",
        "struct C{} impl C{fn f[T,const T:usize](let self){}}",
    ] {
        check(&[&format!("module m {body}")], Some("E0228"));
    }
    for target in ["[T] Box[T]", " Box[u32]"] {
        check(
            &[
                "module a pub struct Box[T]{v:T}",
                &format!("module b import a {{Box}}; impl{target}{{}}"),
            ],
            Some("E0226"),
        );
    }
    for target in ["Option[u32]", "Result[u32,u8]", "[u32;2]"] {
        check(&[&format!("module m impl {target}{{}}")], Some("E0226"));
    }
}
#[test]
fn sink_expressions() {
    for expr in [
        "if b {c} else {c}",
        "match r {Option::Some(x)=>x,Option::None=>c}",
        "r?",
    ] {
        check(
            &[&format!(
                "module m struct C{{}} impl C{{fn take(sink self){{}}}} fn f(let b:bool,let c:C,let r:Option[C])->Option[C]{{({expr}).take();Option::None}}"
            )],
            Some("E0112"),
        );
    }
    check(
        &[
            "module m linear struct L{n:u32} impl L{fn consume(sink self,let v:u32){let L{n}=sink self;}} fn make()->L{L{n:0u32}} fn g()->Option[u32]{Option::None} fn f()->Option[u32]{make().consume(g()?);Option::None}",
        ],
        Some("E0301"),
    );
    both(
        "once",
        r#"module m
struct C{n:u32}
impl C{fn consume(sink self)->u32{self.n}}
fn make(inout n:u32)->C{n=n+1u32;C{n:n}}
test "once"{var n=0u32;let v=make(inout n).consume();if v!=1u32||n!=1u32{trap();}}
"#,
    );
}
#[test]
fn recursive_method() {
    check(
        &[
            "module m struct C{} impl C{fn f[T](let self){self.f[Option[T]]();}} fn g(let c:C){c.f[u8]();}",
        ],
        Some("E0805"),
    );
}
#[test]
fn generic_spaces() {
    let src = "module m struct C{} impl C{fn id[T](let self,copy x:T)->T{x}} fn f(let c:C,let x:u32@enclave)->u32@enclave{c.id[u32](x)}";
    check(&[src], None);
    check(&[&src.replace("->u32@enclave", "->u32")], Some("E0412"));
    let dma = "module m struct C{} impl C{fn accept[T](let self,let x:Slice[T]@dma_shared){}} fn f(let c:C,let x:Slice[u8]@dma_shared){c.accept[u8](x);}";
    check(&[dma], None);
    check(
        &[&dma.replace("Slice[T]@dma_shared", "Slice[T]")],
        Some("E0414"),
    );
}
#[test]
fn inspect_methods() {
    let dir = temp("inspect");
    fs::write(dir.join("m.sx"),"module m struct C{} impl C{fn at[const N:usize](let self)->usize{N} fn mix[const N:usize,T,const M:usize,U](let self)->usize{N+M}} fn f(let c:C)->usize{c.at[3]()+c.at[4]()+c.mix[12,u32,5,u8]()}").unwrap();
    let out = Command::new(BIN)
        .current_dir(&dir)
        .args(["inspect", "--json", "m.sx"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let json = String::from_utf8(out.stdout).unwrap();
    assert!(
        json.split('}').any(|row| row.contains(r#""name":"mix""#)
            && row.contains(r#""type_args":["12","u32","5","u8"]"#)),
        "{json}"
    );
    for n in [3, 4] {
        assert!(
            json.split('}').any(|row| row.contains("\"name\":\"at\"")
                && row.contains(&format!("\"type_args\":[\"{n}\"]"))),
            "{json}"
        );
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn retry_budget() {
    use std::fmt::Write;
    let mut src =
        String::from("module m struct C{} impl C{fn at[const N:usize](let self)->usize{N}");
    for i in 0..35 {
        write!(
            src,
            "fn step{i}[const N:usize](let self)->usize{{self.step{}[N]()}}",
            i + 1
        )
        .unwrap();
    }
    src.push_str("fn step35[const N:usize](let self)->usize{N}} fn f(let c:C){");
    for n in 0..150 {
        write!(src, "c.at[{n}]();").unwrap();
    }
    check(&[&format!("{src}c.step6[1]();}}")], None);
    check(&[&format!("{src}c.step0[1]();}}")], Some("E0805"));
}
