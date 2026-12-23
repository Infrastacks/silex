#![forbid(unsafe_code)]
use std::{fs, path::PathBuf, process::Command};
const BIN: &str = env!("CARGO_BIN_EXE_silexc");
struct Case(PathBuf);
impl Drop for Case {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Case {
    fn new(name: &str, src: &str) -> Self {
        let path = std::env::temp_dir().join(format!("m47-{name}-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        fs::write(path.join("m.sx"), src).unwrap();
        Self(path)
    }
    fn run(&self, args: &[&str], err: Option<&str>) -> String {
        let o = Command::new(BIN)
            .current_dir(&self.0)
            .args(args)
            .output()
            .unwrap();
        let msg = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert_eq!(o.status.success(), err.is_none(), "{args:?} {msg}");
        if let Some(e) = err {
            assert!(msg.contains(e), "{args:?} {e}: {msg}");
        }
        msg
    }
}
fn check(src: &str, err: Option<&str>) {
    let c = Case::new(
        std::thread::current().name().unwrap(),
        &format!("module m {src}"),
    );
    c.run(&["check", "m.sx", "--diag=json"], err);
}
#[test]
fn eliminate() {
    check(
        "fn small(let x:u8) requires x<=127 {} fn use_it(let s:Slice[u8],let k:usize) requires k<s.len requires (forall i in 0..s.len: s[i]<=127) {small(s[k]);}",
        None,
    );
}
#[test]
fn runtime_and_inspect() {
    let src = r#"module m
fn fill(inout s:MutSlice[u8],let n:usize) requires n<=s.len ensures (forall i in 0..n: s[i]<=127) {
 var idx:usize=0;
 while idx<n invariant (idx<=n) && (forall i in 0..idx: s[i]<=127) {s[idx]=10;idx=idx+1;}
}
fn small(let x:u8) requires x<=127 {}
fn read(inout s:MutSlice[u8],let k:usize)->u8 requires k<s.len requires (forall i in 0..s.len: s[i]<=127){small(s[k]);s[k]}
fn unused(let s:Slice[u8]) requires (forall i in 0..s.len: s[i]==99){}
fn caller(inout s:MutSlice[u8]) requires s.len>0 {let n=s.len;fill(inout s,n);read(inout s,0);}
test "run"{var a:[u8;4]=[200u8;4];let v:MutSlice[u8]=a[..];fill(inout v,4);if read(inout v,1)!=10{trap();}}
"#;
    let fmt = |s| silex_fmt::format_source(s, silex_diag::FileId(0)).unwrap();
    let source = fmt(src);
    assert_eq!(source, fmt(&source));
    assert!(
        source.contains("invariant (idx <= n) && (forall i in 0..idx: s[i] <= 127)"),
        "{source}"
    );
    let c = Case::new("runtime", &source);
    c.run(&["fmt", "--check", "m.sx"], None);
    c.run(&["test", "m.sx"], None);
    c.run(&["test", "m.sx", "--release"], None);
    let report = c.run(&["inspect", "--json", "m.sx"], None);
    assert_eq!(report.matches("\"forall_proofs\"").count(), 2, "{report}");
    assert_eq!(report.matches("\"kind\":\"requires\"").count(), 1);
    assert_eq!(report.matches("\"kind\":\"ensures\"").count(), 1);
    let loop_start = source.find("while idx").unwrap();
    let body = loop_start + source[loop_start..].find('{').unwrap();
    let end = body + source[body..].find('}').unwrap() + 1;
    let call = "read(inout s, 0)";
    let start = source.find(call).unwrap();
    for (kind, start, end) in [
        ("requires", start, start + call.len()),
        ("ensures", loop_start, end),
        ("invariant_entry", loop_start, end),
        ("invariant_preservation", body, end),
    ] {
        assert!(
            report.contains(&format!(r#""start":{start},"end":{end},"kind":"{kind}""#)),
            "{source} {report}"
        );
    }
    for key in [
        "\"forall_proofs\":[{\"start\":",
        "\"end\":",
        "\"kind\":\"requires\"",
        "\"kind\":\"ensures\"",
        "\"kind\":\"invariant_entry\"",
        "\"kind\":\"invariant_preservation\"",
        "\"predicate\":\"(forall i in 0..idx: s[i] <= 127)\"",
    ] {
        assert!(report.contains(key), "{report}");
    }
}
#[test]
fn ir() {
    let src = "module m fn f(let s:Slice[usize],let k:usize,let table:[u8;128])->u8 requires k<s.len requires (forall i in 0..s.len: s[i]<=127){table[s[k]]}";
    let mut d = silex_diag::DiagBag::new();
    let m = silex_parser::parse_module(silex_diag::FileId(0), src, &mut d).unwrap();
    let p = silex_typeck::check_module_with_policy(
        &m,
        Some("m.sx".into()),
        silex_typeck::BuildPolicy::default(),
        &mut d,
    )
    .unwrap();
    let proofs = silex_refine::verify_program(&p, &mut d).unwrap();
    assert_eq!(proofs.count(), 2);
    let emit = |pr| {
        silex_codegen_mlir::emit_llvm_ir(
            &silex_ir::lower_program_with_proofs(&p, pr).unwrap(),
            None,
        )
        .unwrap()
    };
    assert!(
        emit(None).matches("label %trap").count()
            > emit(Some(&proofs)).matches("label %trap").count()
    );
}
#[test]
fn scan() {
    check(
        "fn parse(let s:Slice[u8]) requires (forall i in 0..s.len: s[i]<=127){} fn scan(let s:Slice[u8]){var idx:usize=0;while idx<s.len invariant (idx<=s.len) && (forall i in 0..idx: s[i]<=127) {if s[idx]>127 {trap();} idx=idx+1;continue;} parse(s);}",
        None,
    );
}
#[test]
fn weaken() {
    check(
        "fn f(let s:Slice[u8],let n:usize,let m:usize) requires 1<=m && m<=n && n<=s.len requires (forall i in 0..n: 100>=s[i] && s[i]!=0) ensures (forall j in 1..m: s[j]<=127) {}",
        None,
    );
}
#[test]
fn vacuous() {
    check(
        "fn f(let s:Slice[u8]) ensures (forall i in 0..0: s[i]==1){}",
        None,
    );
    for end in [0, 1] {
        check(
            &format!(
                "fn small(let x:u8) requires x<=127 {{}} fn f(let s:[u8;2]) requires (forall i in 0..{end}: s[i]<=127){{small(s[{end}]);}}"
            ),
            Some("E0702"),
        );
    }
    check(
        "fn f(let s:[u8;2]) requires (forall i in 0..3: s[i]==1){}",
        Some("E0702"),
    );
}
#[test]
fn views() {
    for (a, b) in [("s[0..4]", "s[4..8]"), ("s[2..]", "s"), ("s", "s[..]")] {
        check(
            &format!(
                "fn need(let x:Slice[u8]) requires (forall j in 0..x.len: x[j]<=127){{}} fn f(let s:Slice[u8]) requires s.len==8 {{let a:Slice[u8]={a};let b:Slice[u8]={b};var k:usize=0;while k<a.len invariant (k<=a.len) && (forall i in 0..k: a[i]<=127){{if a[k]>127{{trap();}}k=k+1;}} need(a);need(b);}}"
            ),
            Some("E0702"),
        );
    }
    check(
        "struct F{a:[u8;2],b:[u8;2]} fn f(let x:F) requires (forall i in 0..2: x.a[i]==0) ensures (forall i in 0..2: x.b[i]==0){}",
        Some("E0702"),
    );
}
#[test]
fn mutations() {
    for body in [
        "s[0]=200;",
        "let v:MutSlice[u8]=s[..];v[0]=200;",
        "touch(inout s);",
        "if flag{s[0]=200;}",
        "match flag{true=>{s[0]=200;},false=>{},};",
        "for k in 0..s.len{s[k]=200;break;}",
        "while flag{s[0]=200;break;}",
    ] {
        check(
            &format!(
                "fn touch(inout v:MutSlice[u8]){{}} fn f(inout s:MutSlice[u8],let flag:bool) requires s.len>0 requires (forall i in 0..s.len: s[i]<=127) ensures (forall i in 0..s.len: s[i]<=127){{{body}}}"
            ),
            Some("E0702"),
        );
    }
    for (ty, place, body) in [
        ("[u8;2]", "b", "b=[200u8;2];"),
        ("B", "b.x", "b.x=[200u8;2];"),
        ("B", "b.x", "b=B{x:[200u8;2]};"),
    ] {
        check(
            &format!(
                "struct B{{x:[u8;2]}} fn f(inout b:{ty}) requires (forall i in 0..2: {place}[i]<=127) ensures (forall i in 0..2: {place}[i]<=127){{{body}}}"
            ),
            Some("E0702"),
        );
    }
}
#[test]
fn exits() {
    check(
        "fn f(inout s:[u8;2],let flag:bool) requires (forall i in 0..1: s[i]<=127) ensures (forall i in 0..1: s[i]<=127){while flag invariant (forall i in 0..1: s[i]<=127){s[0]=200;break;}}",
        Some("E0702"),
    );
    check(
        "fn f(let s:Slice[u8]){var k:usize=0;while k<s.len invariant (forall i in 0..k: s[i]<=127){k=k+1;continue;}}",
        Some("E0706"),
    );
    check(
        "fn f(let s:[u8;2]){while false invariant (forall i in 0..1: s[i]<=127){}}",
        Some("E0705"),
    );
}
#[test]
fn snapshots() {
    check(
        "fn f(let s:[u8;2],inout limit:u8) requires limit>10 requires (forall i in 0..2: s[i]<limit) ensures (forall i in 0..2: s[i]<limit){limit=limit-10;}",
        Some("E0702"),
    );
    check(
        "fn need(let s:Slice[u8]) requires (forall i in 0..s.len: s[i]<=127){} fn f(let s:Slice[u8]){need(s);}",
        Some("E0702"),
    );
}
#[test]
fn syntax() {
    check(
        "fn forall(let x:u8)->u8{x} fn f(){let forall=1u8;let y=(forall);}",
        None,
    );
    for body in [
        "s[i+1]==1",
        "s[i]==1||s[i]==2",
        "s[i]==a[i]",
        "s[i]==1&&a[i]==2",
        "s[i]==i",
        "(forall j in 0..0: s[j]==1)",
        "!(s[i]==1)",
        "s[i]==old(x)",
    ] {
        check(
            &format!(
                "fn f(let s:Slice[u8],let a:Slice[u8],inout x:u8) ensures (forall i in 0..0: {body}){{}}"
            ),
            Some("E0703"),
        );
    }
    for param in [
        "let s:Slice[u8]@dma_shared",
        "let s:Slice[u8]@enclave",
        "let s:Slice[u8]@gpu",
        "let s:Slice[u8],let i:usize",
    ] {
        check(
            &format!("fn f({param}) requires (forall i in 0..0: s[i]==1){{}}"),
            Some("E0703"),
        );
    }
    check(
        "fn f(let s:Slice[u8]){let x=(forall i in 0..0: s[i]==1);}",
        Some("E0102"),
    );
}
#[test]
fn for_range() {
    check(
        "fn f(inout s:MutSlice[u8]) ensures (forall i in 0..s.len: s[i]<=127){for k in 0..s.len invariant (forall i in 0..k: s[i]<=127){s[k]=1;}}",
        None,
    );
}
#[test]
fn unresolved_and_nested() {
    check(
        "fn f(let s:Slice[u8],let t:Slice[u8],let b:bool) {let v:Slice[u8]=if b{s}else{t};need(v);} fn need(let v:Slice[u8]) requires (forall j in 0..v.len: v[j]<=127){}",
        Some("E0703"),
    );
    check(
        "fn f(let s:Slice[u8]) requires (forall i in 0..s.len: (exists j in 0..1: s[i]==0)){}",
        Some("E0703"),
    );
}
#[test]
fn back_edges() {
    for mutation in [
        "s[0]=200;",
        "let v:MutSlice[u8]=s[..];v[0]=200;",
        "touch(inout s);",
    ] {
        check(
            &format!(
                "fn touch(inout s:MutSlice[u8]){{}} fn small(let x:u8) requires x<=127{{}} fn f(inout s:MutSlice[u8],let flag:bool) requires s.len>0 requires (forall i in 0..s.len: s[i]<=127) {{while flag{{small(s[0]);{mutation}}}}}"
            ),
            Some("E0702"),
        );
    }
}
#[test]
fn invalidated_read() {
    check(
        "fn small(let x:u8) requires x<=127{} fn f(inout s:MutSlice[u8]) requires s.len>0 requires (forall i in 0..s.len: s[i]<=127) {small(s[0]);s[0]=200;small(s[0]);}",
        Some("E0702"),
    );
    check(
        "fn f(inout s:MutSlice[u8]){var k:usize=0;while k<s.len invariant (forall i in 0..k: s[i]<=127){s[k]=1;s[k]=2;k=k+1;}}",
        Some("E0706"),
    );
}
#[test]
fn inout_field() {
    for (field, expected) in [("a", None), ("b", Some("E0702"))] {
        check(
            &format!(
                "struct F{{a:[u8;2],b:[u8;2]}} fn need(inout x:[u8;2]) requires (forall j in 0..2: x[j]<=127) ensures (forall j in 0..2: x[j]<=127){{}} fn f(inout f:F) requires (forall i in 0..2: f.a[i]<=127) ensures (forall i in 0..2: f.{field}[i]<=127) {{need(inout f.a);}}"
            ),
            expected,
        );
    }
}

#[test]
fn budget_sweep() {
    let q = "(forall i in 0..1: s[i]==1)";
    for (post, tail, code) in [
        (String::new(), "need(s);".to_owned(), "E0702"),
        (format!("ensures {q}"), String::new(), "E0702"),
        (
            String::new(),
            format!("while false invariant {q} {{}}"),
            "E0705",
        ),
        (
            String::new(),
            "var k:usize=0;while k<1 invariant (forall i in 0..k: s[i]==1){k=k+1;}".to_owned(),
            "E0706",
        ),
    ] {
        for count in [0, 900] {
            let assumption = if count == 0 {
                ""
            } else {
                "requires (forall i in 0..2: s[i]==0)"
            };
            let src = format!(
                "module m fn need(let s:[u8;2]) requires {q}{{}} fn f(let s:[u8;2]) {assumption} {post} {{{}{tail}}}",
                "s[0];".repeat(count)
            );
            let mut d = silex_diag::DiagBag::new();
            let m = silex_parser::parse_module(silex_diag::FileId(0), &src, &mut d).unwrap();
            let p = silex_typeck::check_module_with_policy(
                &m,
                Some("m.sx".into()),
                silex_typeck::BuildPolicy::default(),
                &mut d,
            )
            .unwrap();
            for budget in
                (0..=if count == 0 { 256 } else { 8 }).chain([32, 128, 512, 4096, 200_000])
            {
                let mut d = silex_diag::DiagBag::new();
                assert!(
                    silex_refine::verify_program_with_budget(&p, &mut d, budget).is_none(),
                    "accepted {post} {tail} at {budget} with {count} reads"
                );
                let expected = if budget == 200_000 { code } else { "E0701" };
                assert!(
                    d.items()
                        .iter()
                        .any(|x| x.code.as_str().starts_with(expected)
                            || (budget != 0 && x.code.as_str().starts_with(code))),
                    "{budget} {d:?}"
                );
            }
        }
    }
}
#[test]
fn stores() {
    let src = "fn small(let x:u8) requires x<=10{} fn f(inout s:MutSlice[u8]) requires s.len>1 requires (forall i in 0..1: s[i]<=10) ensures (forall i in 0..1: s[i]<=10){s[1]=200;small(s[0]);}";
    check(src, None);
    check(
        &src.replace("0..1: s[i]<=10){", "0..2: s[i]<=10){"),
        Some("E0702"),
    );
    check(
        "fn small(let x:u8) requires x==5{} fn f(inout s:MutSlice[u8]) requires s.len>0 {s[0]=5;small(s[0]);}",
        None,
    );
}
#[test]
fn trait_ranges() {
    for generic in ["", "[T]"] {
        for (predicate, expected) in [
            ("s[j]<=10", None),
            ("s[j]<10", Some("E0228")),
            ("s[j]<=11", Some("E0228")),
        ] {
            check(
                &format!(
                    "trait A{{fn f{generic}(let self,let s:Slice[u8]) requires (forall i in 0..s.len: s[i]<=10);}} struct C{{}} impl A for C{{fn f{generic}(let self,let s:Slice[u8]) requires (forall j in 0..s.len: {predicate}){{}}}}"
                ),
                expected,
            );
        }
    }
}
#[test]
fn direct_slice() {
    let c = Case::new(
        "direct",
        "module m fn need(let s:Slice[u8]) requires (forall i in 0..s.len: s[i]==0){} fn f(let v:[u8;2]){need(v[..]);}",
    );
    assert!(
        c.run(&["check", "m.sx", "--diag=json"], Some("E0703"))
            .contains("local variable")
    );
}
#[test]
fn nested_and_receiver() {
    for body in ["b.inner=B{x:[200u8;2]};", "(inout b).change();"] {
        check(
            &format!(
                "struct B{{x:[u8;2]}} struct Outer{{inner:B}} impl Outer{{fn change(inout self){{self.inner.x[0]=200;}}}} fn f(inout b:Outer) requires (forall i in 0..2: b.inner.x[i]<=127) ensures (forall i in 0..2: b.inner.x[i]<=127){{{body}}}"
            ),
            Some("E0702"),
        );
    }
}

#[test]
fn read_budget() {
    let src = "module m fn f(let s:[u8;2]) requires (forall i in 0..2: s[i]==0){s[0];}";
    let mut diagnostics = silex_diag::DiagBag::new();
    let module = silex_parser::parse_module(silex_diag::FileId(0), src, &mut diagnostics).unwrap();
    let program = silex_typeck::check_module_with_policy(
        &module,
        Some("m.sx".into()),
        silex_typeck::BuildPolicy::default(),
        &mut diagnostics,
    )
    .unwrap();
    let read = src.find("s[0]").unwrap();
    assert!((1..=256).any(|budget| {
        let mut errors = silex_diag::DiagBag::new();
        silex_refine::verify_program_with_budget(&program, &mut errors, budget).is_none()
            && errors.items().iter().any(|error| {
                error.span.start as usize == read
                    && error.code == silex_diag::ErrorCode::E0701_REFINEMENT_TIMEOUT
            })
    }));
    check(
        &format!(
            "fn f(let s:[u8;2]) requires (forall i in 0..2: s[i]==0) ensures (forall i in 0..2: s[i]==0){{{}}}",
            "s[0];".repeat(900)
        ),
        None,
    );
}
#[test]
fn store_aliasing_and_ge() {
    check(
        "fn small(let x:u8) requires x<=127 {} fn f(inout s:[u8;4],let j:usize,let k:usize) requires j<4 requires k<4 {s[j]=5; s[k]=200; small(s[j]);}",
        Some("E0702"),
    );
    check(
        "fn fill_ge(inout s:[u8;4]) ensures (forall i in 0..4: s[i]>=5) {var k:usize=0; while (k<4) invariant (k<=4) invariant (forall i in 0..k: s[i]>=5) {s[k]=5; k=k+1;}}",
        None,
    );
}
