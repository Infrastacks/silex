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
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!(
                "silex-m22-{}-{}",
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

fn reject(body: &str, code: &str) {
    let case = Case::new(&format!("module sample {body}"));
    let args = ["check", "sample.sx", "--diag=json"];
    let json = case.run(&args, Some(code));
    assert!(
        json.trim().starts_with('{') && json.contains("\"diagnostics\":["),
        "{json}"
    );
    assert_eq!(json, case.run(&args, Some(code)));
}
const VIEW: &str = "@scoped struct V{buf:MutSlice[u8],len:usize}";
const STACK: &str = "var b:[u8;2]=[0u8;2];var v=V{buf:b[..],len:0usize};";
#[test]
fn syntax() {
    for prefix in ["@scoped", "pub @scoped", "@scoped pub"] {
        let src = format!("module sample {prefix} struct V{{pub buf:Slice[u8]}}");
        let formatted = silex_fmt::format_source(&src, silex_diag::FileId(0)).unwrap();
        assert!(formatted.contains("@scoped"));
        let parse = |s: &str| {
            silex_parser::parse_module(silex_diag::FileId(0), s, &mut silex_diag::DiagBag::new())
                .unwrap()
        };
        let scoped = parse(&formatted);
        assert!(silex_ast::to_json(&scoped).contains("\"scoped\":true"));
        let plain = parse(&formatted.replace("@scoped", ""));
        assert!(silex_fmt::verify_ast_equivalence(&scoped, &plain).is_err());
        Case::new(&formatted).run(&["fmt", "--check", "sample.sx"], None);
    }
    for item in ["fn f(){}", "enum E{A}", "@repr(C) struct S{pub n:u8}"] {
        reject(&format!("@scoped {item}"), "E0807");
    }
    reject("@scoped linear struct S{}", "E0307");
    reject("linear struct L{} @scoped struct S{l:L}", "E0307");
}
#[test]
fn confinement() {
    reject(
        "@scoped struct S[T]{b:MutSlice[T]} fn f[T](let s:S[T]){}",
        "E0112",
    );
    reject(
        &format!("{VIEW} fn f(){{{STACK}let w=sink v;v.len;}}"),
        "E0302",
    );
    for item in [
        "fn f()->V{loop{}}",
        "struct X{v:V}",
        "enum E{X(V)}",
        "struct X{vs:[V;2]}",
        "type A=V; struct X{v:Option[A]}",
        "struct X{v:Result[V,u8]}",
        "struct X[T]{v:T} fn f(let a:X[V]){}",
        "fn f(let a:Slice[V]){}",
        "fn f(inout a:MutSlice[V]){}",
    ] {
        reject(&format!("{VIEW} {item}"), "E0201");
    }
    for item in [
        "export \"C\" fn f(inout a:V){}",
        "struct X{v:V} export \"C\" fn f(let x:X){}",
        "struct X{v:V} extern \"C\" {fn f(let x:X);}",
        "extern \"C\" {fn f(let a:V);}",
        "type A=V; @repr(C) struct X{pub a:A} export \"C\" fn f(let a:X){}",
    ] {
        reject(&format!("{VIEW} {item}"), "E0601");
    }
    reject(&format!("{VIEW} fn f(let v:V){{}}"), "E0112");
}
#[test]
fn exclusivity() {
    for (op, code) in [
        ("v=V{buf:b[..],len:0usize}", "E0206"),
        ("v.buf=b[..]", "E0206"),
        ("b[0]", "E0204"),
        ("let _=sink b", "E0204"),
        ("b[0]=1", "E0204"),
        ("let y=v", "E0112"),
        ("g(inout v,inout v)", "E0203"),
    ] {
        reject(
            &format!("{VIEW} fn g(inout x:V,inout y:V){{}} fn f(){{{STACK}{op};v.len;}}"),
            code,
        );
    }
    reject(
        &format!(
            "{VIEW} @scoped struct W{{v:V}} fn f(){{{STACK}var w=W{{v:sink v}};w.v=V{{buf:b[..],len:0usize}};}}"
        ),
        "E0206",
    );
    reject(
        "@scoped struct P{a:MutSlice[u8],b:MutSlice[u8]} fn f(){var b:[u8;2]=[0u8;2];var p=P{a:b[..],b:b[..]};p.a[0]=p.b[0];}",
        "E0204",
    );
    reject(
        &format!(
            "{VIEW} fn f(){{var v={{var b:[u8;2]=[0u8;2];V{{buf:b[..],len:0usize}}}};v.len;}}"
        ),
        "E0207",
    );
    reject(
        &format!(
            "{VIEW} fn f(){{var b:[u8;2]=[0u8;2];var v:V@enclave=V{{buf:b[..],len:0usize}};}}"
        ),
        "E0412",
    );
}
#[test]
fn arena_roots() {
    for (op, code) in [
        ("arena_used(a)", "E0204"),
        ("arena_reset(inout a)", "E0204"),
        ("arena_alloc(inout a,1)", "E0204"),
        ("g(inout v,inout a)", "E0203"),
    ] {
        reject(
            &format!(
                "{VIEW} fn g(inout v:V,inout a:Arena[8]){{}} fn f(let flag:bool){{var a:Arena[8]=Arena::new();var b:Arena[8]=Arena::new();let r=if flag{{arena_alloc_slice[u8](inout a,2)}}else{{arena_alloc_slice[u8](inout b,2)}};match r{{Ok(x)=>{{var v=V{{buf:x,len:0usize}};{op};v.buf[0];}},Err(_)=>{{}}}}}}"
            ),
            code,
        );
    }
}
#[test]
fn allocation_types() {
    for (decl, ty) in [
        ("type N=u8 where self>0;", "N"),
        ("type N=u8 where self>0; struct X{v:N}", "X"),
        ("enum E{A,B}", "E"),
        ("struct X{}", "X"),
        ("enum E{A,B} struct X{v:[E;2]}", "X"),
        ("", "MutSlice[u8]"),
        ("", "cap Net"),
        ("", "AtomicU32"),
        ("@align(32) struct X{v:u8}", "X"),
        ("linear struct X{v:u8}", "X"),
        ("", "[u8;0]"),
        (
            "type Length[const N:usize]=usize where self<=N;",
            "Length[3]",
        ),
    ] {
        reject(
            &format!(
                "{decl} fn f(){{var a:Arena[32]=Arena::new();arena_alloc_slice[{ty}](inout a,0);}}"
            ),
            "E0225",
        );
    }
}
#[test]
fn dag() {
    let mut s = String::from("@scoped struct S0{b:Slice[u8]}");
    for n in 1..=30 {
        write!(s, "@scoped struct S{n}{{a:S{},b:S{}}}", n - 1, n - 1).unwrap();
    }
    reject(&s, "E0805");
}
const HOST: &str = r#"module sample
import core.collections {SliceVec,slice_vec_push,slice_vec_get,slice_vec_pop,slice_vec_clear,slice_vec_set};
@align(16) struct Row{x:u64,y:[u8;8]}
fn unpack(let x:Option[u64])->u64{match x{Option::Some(v)=>v,Option::None=>99u64,}}
fn use_vec(inout v:SliceVec[u64]){
 if !slice_vec_push(inout v,7u64)||!slice_vec_push(inout v,8u64)||slice_vec_push(inout v,9u64){trap();}
 if !slice_vec_set(inout v,0,4u64)||slice_vec_set(inout v,2,3u64){trap();}
 if unpack(slice_vec_get(inout v,0))!=4||unpack(slice_vec_pop(inout v))!=8{trap();}
 let read:Slice[u64]=v.buf[0..v.len];if read[0]!=4{trap();}
 if unpack(slice_vec_get(inout v,1))!=99{trap();}
 slice_vec_clear(inout v);if v.len!=0||unpack(slice_vec_pop(inout v))!=99{trap();}
}
export "C" fn exercise(let huge:usize){
 var b:[u64;2]=[0u64;2];var v=SliceVec[u64]{buf:b[..],len:0usize};use_vec(inout v);
 var a:Arena[32]=Arena::new();
 match arena_alloc_slice[u8](inout a,1){Ok(x)=>{x[0]=42;},Err(_)=>trap()}
 match arena_alloc_slice[u64](inout a,huge){Err(AllocErr::Overflow)=>{},_=>trap()}
 match arena_alloc_slice[u64](inout a,4){Err(AllocErr::OutOfMemory)=>{},_=>trap()}
 match arena_alloc_slice[Row](inout a,0){Ok(x)=>{if x.len!=0{trap();}},Err(_)=>trap()}
 if arena_used(a)!=1{trap();}
 let x=match arena_alloc_slice[Row](inout a,1){Ok(t)=>t,Err(_)=>trap()};
 if x[0].x!=0||x[0].y[7]!=0{trap();}x[0].x=123;
 if arena_used(a)!=32{trap();}
 match arena_alloc_slice[Row](inout a,0){Ok(t)=>{if t.len!=0{trap();}},Err(_)=>trap()}
 arena_reset(inout a);
 let words=match arena_alloc_slice[u64](inout a,2){Ok(t)=>t,Err(_)=>trap()};
 var w=SliceVec[u64]{buf:words,len:0usize};use_vec(inout w);
}"#;
#[test]
fn host() {
    Case::new(&format!(
        "{HOST} test \"vectors\"{{exercise(18446744073709551615usize);}}"
    ))
    .execute();
}
#[test]
fn rv32() {
    let case = Case::new(HOST);
    case.run(
        &[
            "build",
            "sample.sx",
            "--release",
            "--freestanding",
            "--target",
            "riscv32imac-unknown-none-elf",
            "--emit=llvm-ir",
        ],
        None,
    );
    let ll = case.read("sample.ll");
    assert!(
        ll.contains("alloca i8, i32 48, align 16") && ll.contains("llvm.umul.with.overflow.i32")
    );
}
const ENCLAVE: &str = r#"module sample
import core.collections {SliceVec,slice_vec_push_enclave,slice_vec_get_enclave,slice_vec_pop_enclave,slice_vec_clear_enclave,slice_vec_set_enclave};
fn exercise(let early:bool)->bool@enclave{
 var stack:[u64;1]@enclave=[0u64;1];
 var s=SliceVec[u64]{buf:stack[..],len:0usize};
 if !slice_vec_push_enclave(inout s,23u64){return false;}
 if s.buf[0]!=23{return false;}
 var a:Arena[32]@enclave=Arena::new();
 let b=match arena_alloc_slice[u64](inout a,4){Ok(x)=>x,Err(_)=>return false};
 var v=SliceVec[u64]{buf:b,len:0usize};
 if !slice_vec_push_enclave(inout v,7u64){return false;}
 if early{return v.buf[0]==7u64;}
 if !slice_vec_set_enclave(inout v,0,9u64){return false;}
 match slice_vec_get_enclave(inout v,0){Option::Some(n)=>{if n!=9{return false;}},Option::None=>return false}
 match slice_vec_pop_enclave(inout v){Option::Some(n)=>{if n!=9{return false;}},Option::None=>return false}
 slice_vec_clear_enclave(inout v);
 v.buf[3]=42;
 arena_reset(inout a);
 match arena_alloc_slice[u64](inout a,4){Ok(x)=>x[0]==0 && x[3]==0,Err(_)=>false}
}
export "C" fn probe(let d:cap Declassify,let early:bool)->bool{declassify(exercise(early),d)}
"#;
#[test]
fn enclave() {
    let case = Case::new(ENCLAVE);
    fs::write(
        case.0.join("silex.toml"),
        "[policy]\ncapabilities=[\"Declassify\"]\n",
    )
    .unwrap();
    fs::write(
        case.0.join("test.c"),
        "#include \"sample.h\"\nint main(void){return !(probe(1) && probe(0));}",
    )
    .unwrap();
    for flags in [
        &["build", "sample.sx"][..],
        &[
            "build",
            "sample.sx",
            "--release",
            "--emit=llvm-ir,obj,header",
        ],
    ] {
        case.run(flags, None);
        for (cmd, args) in [
            ("clang", &["test.c", "sample.o", "-o", "probe"][..]),
            ("./probe", &[]),
        ] {
            let out = Command::new(cmd)
                .current_dir(&case.0)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
        }
    }
    let out = Command::new("clang")
        .current_dir(&case.0)
        .args(["-O3", "-S", "-emit-llvm", "sample.ll", "-o", "optimized.ll"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let ll = case.read("optimized.ll");
    assert!(ll.matches("i64 48, i1 true").count() >= 2, "{ll}");
}
#[test]
fn inline_storage_cannot_escape() {
    reject(
        "@scoped struct S{buf:Slice[u8],owned:[u8;2]} fn f(){var x:[u8;2]=[0u8;2];let leaked:Slice[u8]={let v=S{buf:x[..],owned:[1u8;2]};let sub:Slice[u8]=v.owned[..];sub};leaked[0];}",
        "E0207",
    );
}
#[test]
fn optimized_exit_paths() {
    for exit in ["if early{return b[0];} 0u64", "b[0]"] {
        let case = Case::new(&format!(
            r#"module sample
 fn secret(let early:bool)->u64@enclave{{
 var a:Arena[48]@enclave=Arena::new();
 let b=match arena_alloc_slice[u64](inout a,6){{Ok(x)=>x,Err(_)=>trap()}};
 b[0]=42;{exit}
 }}
 export "C" fn probe(let d:cap Declassify,let early:bool)->u64{{declassify(secret(early),d)}}"#
        ));
        fs::write(
            case.0.join("silex.toml"),
            "[policy]\ncapabilities=[\"Declassify\"]\n",
        )
        .unwrap();
        case.run(&["build", "sample.sx", "--release", "--emit=llvm-ir"], None);
        let output = Command::new("clang")
            .current_dir(&case.0)
            .args(["-O3", "-S", "-emit-llvm", "sample.ll", "-o", "optimized.ll"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let ll = case.read("optimized.ll");
        let body = ll
            .split("@probe(")
            .nth(1)
            .unwrap()
            .split("\n}")
            .next()
            .unwrap();
        assert_wiped_returns(body, exit.starts_with("if"));
    }
}

#[test]
fn shared_projections_stay_shared() {
    for (decl, field, path) in [
        ("", "Slice[u8]", "slice"),
        (
            "@scoped struct Inner{slice:Slice[u8]}",
            "Inner",
            "slice.slice",
        ),
        ("", "Slice[[u8;2]]", "slice[0]"),
    ] {
        reject(
            &format!(
                "{decl} @scoped struct ReadView{{slice:{field}}} fn f(let reader:{field}){{var rv=ReadView{{slice:reader}};let forged:MutSlice[u8]=rv.{path}[..];forged[0]=1;}}"
            ),
            "E0205_MUT_SLICE_FROM_IMMUT",
        );
    }
}
#[test]
fn resliced_storage_cannot_escape() {
    reject(
        "@scoped struct S{buf:Slice[u8],owned:[u8;2]} fn f(){var x:[u8;2]=[0u8;2];let leaked:Slice[u8]={let v=S{buf:x[..],owned:[1u8;2]};(v.owned[..])[..]};leaked[0];}",
        "E0207_BORROW_OUTLIVES_ROOT",
    );
}
#[test]
fn scoped_guard_modes() {
    let guard = "@scoped struct ScopedGuard{pub id:u64}";
    Case::new(&format!(
        "module sample {guard} fn f(let a:ScopedGuard)->u64{{let b=a;b.id+a.id}}"
    ))
    .run(&["check", "sample.sx"], None);
    reject(
        &format!("{guard} fn f(copy a:ScopedGuard){{}}"),
        "E0213_NOT_COPY",
    );
    reject(
        &format!("{guard} comptime fn f(let a:ScopedGuard)->u64{{a.id}}"),
        "E0802",
    );
}
#[test]
fn generic_modes() {
    for mode in ["sink", "copy"] {
        reject(
            &format!(
                "import core.collections {{SliceVec}}; pub fn bad_{mode}[T]({mode} v:SliceVec[T]){{}}"
            ),
            "E0112",
        );
    }
}
#[test]
fn arena_diagnostics() {
    reject(
        "kernel fn k(){var a:Arena[8]=Arena::new();arena_alloc_slice[u8](inout a,1);}",
        "E0416",
    );
    for ty in ["Option[T]", "Choice[T]"] {
        reject(
            &format!(
                "enum Choice[T]{{A(T),B}} fn f[T](){{var a:Arena[8]=Arena::new();arena_alloc_slice[{ty}](inout a,1);}}"
            ),
            "E0225",
        );
    }
    let json = Case::new(
        "module sample fn f(){var a:Arena[8]=Arena::new();arena_alloc_slice[Unknown](inout a,1);}",
    )
    .run(&["check", "sample.sx", "--diag=json"], Some("E0208"));
    assert!(!json.contains("E0225"), "{json}");
}
#[test]
fn repeated_fields_share_budget() {
    let mut s = String::from("struct A0{x:u8} @scoped struct S0{b:Slice[u8]}");
    for n in 1..=8 {
        for (prefix, name) in [("@scoped ", "S"), ("", "A")] {
            write!(
                s,
                "{prefix}struct {name}{n}{{a:{name}{},b:{name}{}}}",
                n - 1,
                n - 1
            )
            .unwrap();
        }
    }
    Case::new(&format!("module sample {s} fn f(let v:S8){{let w=v;var a:Arena[512]=Arena::new();arena_alloc_slice[A8](inout a,1);}}")).run(&["check","sample.sx"],None);
    s.push_str("@scoped struct Wide{");
    for i in 0..256 {
        write!(s, "f{i}:S8,").unwrap();
    }
    s.push('}');
    reject(&s, "E0805_GENERIC_INSTANTIATION_LIMIT");
}

// LLVM can merge the exits after emitting a separate wipe in each branch.
// Walk back from each return, stopping only at a volatile arena wipe.
fn assert_wiped_returns(body: &str, early: bool) {
    use std::collections::{HashMap, HashSet};
    let mut predecessors = HashMap::<_, Vec<_>>::new();
    let mut wipes = HashSet::new();
    let mut pending = Vec::new();
    let mut block = "";
    for line in body.lines().map(str::trim) {
        if let Some(label) = line
            .split_whitespace()
            .next()
            .and_then(|w| w.strip_suffix(':'))
        {
            block = label;
        } else if line.contains("@llvm.memset.") && line.contains("i8 0, i64 64, i1 true") {
            wipes.insert(block);
        } else if line.starts_with("br ") {
            for target in line.split("label %").skip(1) {
                let name = target.split([',', ' ']).next().unwrap();
                predecessors.entry(name).or_default().push(block);
            }
        } else if line.starts_with("ret i64 ") {
            pending.push(block);
        }
    }
    assert!(!pending.is_empty(), "{body}");
    let mut visited = HashSet::new();
    let mut cleared = HashSet::new();
    while let Some(label) = pending.pop() {
        if !visited.insert(label) {
            continue;
        }
        if wipes.contains(label) {
            cleared.insert(label);
            continue;
        }
        let parents = predecessors
            .get(label)
            .unwrap_or_else(|| panic!("unwiped path at {label}: {body}"));
        pending.extend(parents);
    }
    assert!(cleared.len() >= if early { 2 } else { 1 }, "{body}");
}
