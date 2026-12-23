#![forbid(unsafe_code)]
use std::{fs, path::PathBuf, process::Command};
struct Project(PathBuf);
impl Drop for Project {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
impl Project {
    fn new(name: &str, src: &str) -> Self {
        let p = Self(std::env::temp_dir().join(format!("silex24-{}-{name}", std::process::id())));
        fs::create_dir(&p.0).unwrap();
        p.write("main.sx", src);
        p
    }
    fn write(&self, n: &str, s: &str) {
        fs::write(self.0.join(n), s).unwrap();
    }
    fn run(&self, args: &[&str], ok: bool) -> String {
        let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&self.0)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.success(), ok, "{args:?} {out:?}");
        let s = String::from_utf8(out.stdout).unwrap();
        for needle in ["/tmp/", "/private/", "/Users/", self.0.to_str().unwrap()] {
            assert!(!s.contains(needle), "{s}");
        }
        s
    }
}
#[test]
fn snapshot() {
    let p = Project::new("one", "module a fn leaf(){} fn caller(){leaf();}");
    let s = p.run(&["inspect", "--json", "main.sx"], true);
    assert!(
        s.contains(r#""frame_bytes":80,"max_call_chain_bytes":160"#),
        "{s}"
    );
}

// Use an independent JSON parser so broken escaping cannot pass substring checks.
fn schema(json: &str, assertions: &str) {
    use std::io::Write;
    let mut child = Command::new("python3")
        .args([
            "-c",
            &format!("import json,sys\nd=json.load(sys.stdin)\n{assertions}"),
        ])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(json.as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success(), "{json}");
}
#[test]
fn declarations_and_layout() {
    let p = Project::new(
        "types",
        r"module example
pub trait Read { const N:usize; fn read(let x:Self)->usize; }
struct Word {v:usize}
impl Read for Word { const N:usize=1; fn read(let x:Word)->usize{x.v} }
struct Unused[T]{v:T}
struct Buf[T,const N:usize]{data:[T;N]}
enum Flag[const N:usize]{A([u8;N]),B}
fn use_it(let b:Buf[u32,3],let f:Flag[4])->usize{b.data[0] as usize}",
    );
    for (target, bytes) in [
        (silex_ast::TargetLayout::host().triple, 8),
        ("wasm32-unknown-unknown", 4),
        ("riscv32imac-unknown-none-elf", 4),
    ] {
        let s = p.run(
            &[
                "inspect",
                "--json",
                "--target",
                target,
                "--freestanding",
                "main.sx",
            ],
            true,
        );
        assert!(!s.contains("silex_const_"));
        schema(
            &s,
            &format!(
                r"
assert d['schema_version']==1 and d['compiler_version']=='{}'
assert d['target']==dict(triple='{target}',pointer_bytes={bytes},pointer_align={bytes},endian='little')
assert d['traits']==[dict(name='Read',module='example',is_pub=True,type_params=[],assoc_consts=['N'],methods=['read'])]
assert d['impls']==[dict(trait='Read',target_type='Word',module='example',methods=['read'])]
types=dict(((t['name'],tuple(t['type_args'])),t['layout']) for t in d['types'])
assert types['Word',()]['size']=={bytes}
assert types['Unused',()] is None
assert types['Buf',('u32','3')]['size']==12
assert types['Flag',('4',)]['variants'][0]['fields'][0]['offset']==1
assert d['functions'][-1]['params'][0]['type']=='Buf[u32, 3]'
",
                silex_diag::COMPILER_VERSION
            ),
        );
    }
    assert_eq!(fs::read_dir(&p.0).unwrap().count(), 1);
}

#[test]
fn unknown_stack() {
    let p = Project::new(
        "recursive",
        "module a fn recur(){recur();} fn caller(){recur();}",
    );
    let s = p.run(&["inspect", "--json", "main.sx"], true);
    assert_eq!(s.matches("\"max_call_chain_bytes\":null").count(), 2);
    let err = p.run(
        &[
            "inspect",
            "--json",
            "--diag=json",
            "--max-stack-bytes=1024",
            "main.sx",
        ],
        false,
    );
    assert!(err.contains("E0606") && !err.contains("\"modules\""));
    let ffi = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/phase0/enclave_non_leakage");
    let s = p.run(&["inspect", "--json", ffi.to_str().unwrap()], true);
    schema(
        &s,
        "e,=d['extern_functions']\nassert e['name']=='sha256_enclave' and e['capabilities']==['Crypto']",
    );
    schema(
        &s,
        "f=next(f for f in d['functions'] if f['name']=='hash_enclave_prompt')\nassert f['max_call_chain_bytes'] is None and f['capabilities']==['Crypto'] and f['params'][0]['space']=='enclave'",
    );
}

#[test]
fn checkout_and_encoding() {
    let first = Project::new(
        "checkout-first",
        "module a import b {helper}; fn call(){helper();}",
    );
    let second = Project::new(
        "other-root",
        "module a import b {helper}; fn call(){helper();}",
    );
    let name = "odd % #?\"\\\n.sx";
    let run = |p: &Project| {
        p.write("silex.toml", "");
        p.write(name, "module b pub fn helper(){}");
        let root = p.0.to_str().unwrap();
        let snap = p.run(&["inspect", "--json", root], true);
        schema(
            &snap,
            r#"assert d['modules']==[dict(name='a',package='root',path='main.sx'),dict(name='b',package='root',path='odd % #?"\\\n.sx')]"#,
        );
        p.write(name, "module b\npub fn helper(){unknown();}");
        let sarif = p.run(&["check", "--diag=sarif", root], false);
        schema(
            &sarif,
            r"
run=d['runs'][0]
assert run['columnKind']=='utf16CodeUnits'
assert d['version']=='2.1.0' and d['$schema']=='https://json.schemastore.org/sarif-2.1.0.json'
driver=run['tool']['driver']
result=run['results'][0]
assert driver['name']=='silexc' and result['ruleId']==driver['rules'][0]['id']
assert result['level']=='error' and result['properties']['obligation']['kind']
loc=result['locations'][0]['physicalLocation']
assert loc['artifactLocation']['uri']=='odd%20%25%20%23%3F%22%5C%0A.sx'
r=loc['region']
assert r['startLine']==r['endLine']==2 and 0<r['startColumn']<=r['endColumn']
",
        );
        (snap, sarif)
    };
    assert_eq!(run(&first), run(&second));
}

#[test]
fn sarif_commands() {
    let p = Project::new("commands", "module a fn leaf(){}");
    p.write("silex.toml", "");
    for cmd in ["lock", "check", "build", "inspect"] {
        let s = p.run(&[cmd, "--diag=sarif", "."], true);
        schema(
            &s,
            "assert d['runs'][0]['results']==[] and d['runs'][0]['tool']['driver']['rules']==[]",
        );
        let s = p.run(&[cmd, "--diag=sarif", "missing.sx"], false);
        schema(&s, "assert d['runs'][0]['results'][0]['locations']==[]");
    }
    let out = p.0.join("main.sx/invalid");
    let s = p.run(
        &["build", ".", "--diag=sarif", "--out", out.to_str().unwrap()],
        false,
    );
    assert!(s.contains("E0603"));
    p.write("main.sx", "module a fn bad()->u64{true}");
    for cmd in ["check", "build", "inspect", "lock"] {
        let s = p.run(&[cmd, "--locked", "--diag=sarif", "."], false);
        schema(
            &s,
            "r=d['runs'][0]\nassert r['results'][0]['locations'][0]['physicalLocation']['region']['startLine']==1\nassert r['tool']['driver']['rules'][0]['fullDescription']['text']",
        );
    }
    p.write("silex.toml", &format!("bad syntax {}", p.0.display()));
    let s = p.run(&["inspect", "--json", "--diag=sarif", "."], false);
    assert!(s.contains("silex.toml") && !s.contains("\"modules\""));
}

fn rejected(p: &Project, input: &str) {
    let read = || fs::read(p.0.join("silex.lock")).ok();
    let before = read();
    for cmd in ["check", "inspect", "build", "test", "lock"] {
        let mut args = vec![cmd, "--locked", input];
        args.push(if cmd == "test" {
            "--diag=json"
        } else {
            "--diag=sarif"
        });
        if cmd == "inspect" {
            args.push("--json");
        }
        let s = p.run(&args, false);
        assert!(
            s.contains("E0506") && !s.contains("\"passed\"") && !s.contains("\"modules\""),
            "{s}"
        );
        assert_eq!(read(), before);
        assert!(!p.0.join("main.o").exists());
    }
}
#[test]
fn locked_confinement() {
    use std::os::unix::fs::symlink;
    let p = Project::new("locked", r#"module a test "must not run"{trap();}"#);
    let outside = Project::new("outside", "module other");
    p.write("silex.toml", "");
    rejected(&p, ".");
    p.run(&["lock", "."], true);
    p.run(&["lock", "--locked", "."], true);
    p.write("silex.lock", "schema_version = 2\n");
    rejected(&p, ".");
    p.run(&["lock", "."], true);
    for (entry, file) in [
        ("evil.sx", "main.sx"),
        ("silex.toml", "main.sx"),
        ("silex.lock", "main.sx"),
        ("vendor", ""),
        ("link", ""),
    ] {
        let path = p.0.join(entry);
        let saved = p.0.join("backup");
        if path.exists() {
            fs::rename(&path, &saved).unwrap();
        }
        symlink(outside.0.join(file), &path).unwrap();
        rejected(&p, if entry == "link" { "link/main.sx" } else { "." });
        fs::remove_file(path).unwrap();
        if saved.exists() {
            fs::rename(&saved, p.0.join(entry)).unwrap();
        }
    }
    fs::create_dir_all(p.0.join("vendor/b")).unwrap();
    p.write("silex.toml", "[dependencies]\nb=\"vendor/b\"");
    p.write("vendor/b/silex.toml", "");
    p.write("vendor/b/b.sx", "module b.lib");
    p.run(&["lock", "."], true);
    p.write("vendor/b/b.sx", "module b.lib fn changed(){}");
    rejected(&p, ".");
}

#[test]
fn single_file_and_legacy_paths() {
    let p = Project::new("absolute", "module a fn f(){unknown();}");
    let path = p.0.join("main.sx");
    let file = path.to_str().unwrap();
    let legacy = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .args(["check", file, "--diag=json"])
        .output()
        .unwrap();
    assert!(String::from_utf8(legacy.stdout).unwrap().contains(file));
    let s = p.run(&["check", file, "--diag=sarif"], false);
    assert!(s.contains(r#""uri":"main.sx""#));
    p.write("main.sx", "module a");
    let s = p.run(&["inspect", "--json", file], true);
    assert!(s.contains(r#""path":"main.sx""#));
    fs::create_dir(p.0.join("src")).unwrap();
    p.write("src/nested.sx", "module b");
    p.write("silex.toml", "");
    let nested = p.0.join("src/nested.sx");
    let s = p.run(&["inspect", "--json", nested.to_str().unwrap()], true);
    assert!(s.contains(r#""path":"src/nested.sx""#));
}

#[test]
fn locked_firewall() {
    let p = Project::new("firewall", "module a");
    fs::create_dir_all(p.0.join("vendor/b")).unwrap();
    p.write("silex.toml", "[dependencies]\nb=\"vendor/b\"");
    p.write("vendor/b/silex.toml", "[policy]\ncapabilities=[\"Net\"]");
    p.write("vendor/b/b.sx", "module b.lib");
    p.run(&["lock", "."], true);
    let lock = fs::read(p.0.join("silex.lock")).unwrap();
    for cmd in ["check", "inspect", "test", "build", "lock"] {
        let s = p.run(&[cmd, "--locked", "--diag=json", "."], false);
        assert!(s.contains("E0503") && !s.contains("\"modules\"") && !s.contains("\"passed\""));
        assert_eq!(fs::read(p.0.join("silex.lock")).unwrap(), lock);
    }
}

#[test]
fn legacy_error_paths() {
    let p = Project::new("legacy", "module a");
    let check = |cmd: &str, message: &str, file: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&p.0)
            .args([cmd, ".", "--diag=json"])
            .output()
            .unwrap();
        assert!(!out.status.success());
        schema(
            &String::from_utf8(out.stdout).unwrap(),
            &format!(
                "e,=d['diagnostics']\nassert e['message']=={message:?} and e['span']['file']=={file:?}"
            ),
        );
    };
    p.write("silex.toml", "[bad/path]\n");
    for cmd in ["check", "build", "test", "lock"] {
        check(
            cmd,
            "unknown section `[bad/path]` in silex.toml",
            p.0.canonicalize()
                .unwrap()
                .join("silex.toml")
                .to_str()
                .unwrap(),
        );
    }
    fs::create_dir_all(p.0.join("vendor/b")).unwrap();
    p.write("silex.toml", "[dependencies]\nb=\"vendor/b\"");
    check("lock", "vendor/b: missing silex.toml", "<unknown>");
}

#[test]
fn stable_methods_and_caps() {
    let src = "module a trait A{fn f(let x:Self)->u32{Self::g(x)} fn g(let x:Self)->u32;} struct B{} impl A for B{fn g(let x:Self)->u32{4u32}} fn testit()->u32{B::f(B{})} struct Buf[const N:usize]{data:[u8;N]} fn pair(let t:(u32,u64),let r:RootCap,let b:Buf[3]){}";
    let p = Project::new("methods", src);
    let inspect = || p.run(&["inspect", "--json", "main.sx"], true);
    let s = inspect();
    for prefix in ["silex_const_", "$impl", "$default", "$tuple"] {
        assert!(!s.contains(prefix), "{s}");
    }
    schema(
        &s,
        "f={x['name']:x for x in d['functions']}\nassert {'f','g'}<=f.keys() and f['pair']['params'][0]['type']=='(u32, u64)' and f['pair']['capabilities']==['RootCap']",
    );
    p.write("main.sx", &src.replace("impl A", "\n// moved\n  impl A"));
    assert_eq!(s, inspect());
    p.write("main.sx", "module a fn nested(let n:Option[cap Net]){}");
    assert!(
        p.run(&["inspect", "--json", "--diag=json", "main.sx"], false)
            .contains("E0201")
    );
}

#[test]
fn lock_first_and_line_endings() {
    let p = Project::new("endings", "module a fn bad()->u64{true}");
    p.write("silex.toml", "");
    p.run(&["lock", "."], true);
    assert_eq!(
        fs::read_to_string(p.0.join("silex.lock")).unwrap(),
        "schema_version = 1\n"
    );
    p.run(&["lock", "--locked", "."], false);
    p.write("main.sx", "module a");
    for text in ["schema_version = 1\r\n", "schema_version = 1"] {
        p.write("silex.lock", text);
        p.run(&["lock", "--locked", "."], true);
        assert_eq!(fs::read_to_string(p.0.join("silex.lock")).unwrap(), text);
    }
}

#[test]
fn usage_and_input_errors() {
    let p = Project::new("usage", "module a");
    for fmt in ["--diag=human", "--diag=json"] {
        let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .args(["check", fmt, "--oops"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"unknown flag: --oops\n");
    }
    schema(
        &p.run(&["check", "--diag=sarif", "--oops"], false),
        "assert '--oops' in d['runs'][0]['results'][0]['message']['text']",
    );
    std::os::unix::fs::symlink("main.sx", p.0.join("link")).unwrap();
    for (path, msg) in [("link", "symlinked input"), ("missing", "missing input")] {
        schema(
            &p.run(&["check", "--diag=sarif", path], false),
            &format!("assert d['runs'][0]['results'][0]['message']['text']=={msg:?}"),
        );
    }
}
