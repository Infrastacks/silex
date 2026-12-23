#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use wasi::*;

#[test]
fn brands() {
    let d = temp();
    d.grant(&format!(
        "{RW},{},{}",
        RW.replace('/', "/in"),
        RW.replace('/', "/out")
    ));
    for (a, b, err) in [
        ("WasiFd", r#"WasiFd[Root("/")]"#, None),
        (r#"WasiFd[Root("/")]"#, "WasiFd", None),
        ("WasiFd", r#"WasiFd[Root("/in")]"#, Some("E0202")),
        (r#"WasiFd[Root("/in")]"#, "WasiFd", Some("E0202")),
        (
            r#"WasiFd[Root("/in")]"#,
            r#"WasiFd[Root("/out")]"#,
            Some("E0202"),
        ),
    ] {
        d.source(&format!(
            "fn take(sink x:{b})->{b}{{sink x}} fn pass(sink x:{a})->{b}{{take(sink x)}}"
        ));
        d.run(&["check", "m.sx"], TARGETS[1], err);
    }
}

#[test]
fn wrappers() {
    let d = temp();
    for root in ["/in", "/out"] {
        let fd = format!(r#"WasiFd[Root("{root}")]"#);
        d.source(&format!(
            r"linear struct Holder[T]{{fd:T}}
 linear enum File{{Open({fd}),Closed}}
 fn pass[T](sink x:Holder[T])->Holder[T]{{sink x}}
 fn wrap(sink x:Holder[{fd}])->Result[Holder[{fd}],u32]{{Result::Ok(pass[{fd}](sink x))}}
 fn forward(sink f:File)->File{{sink f}}"
        ));
        d.run(&["check", "m.sx"], TARGETS[1], None);
    }
}

#[test]
fn invalid_roots() {
    let d = temp();
    for bad in [
        "../escape",
        "/a//b",
        "/a/",
        "/a/.",
        "/..",
        r"/a\\b",
        r"/a/\x2e\x2e",
        r"/a\0b",
        "",
        "/é",
        &format!("/{}", "a".repeat(256)),
    ] {
        d.source(&format!(r#"fn f(sink x:WasiFd[Root("{bad}")]){{}}"#));
        d.run(&["check", "m.sx"], TARGETS[1], Some("E0509"));
    }
    for arg in ["u32", r#"Root("/a"),Root("/b")"#, ""] {
        d.source(&format!("fn f(sink x:WasiFd[{arg}]){{}}"));
        d.run(&["check", "m.sx"], TARGETS[1], Some("E0509"));
    }
}

#[test]
fn trait_coherence_and_const_generics() {
    let d = temp();
    // Exact syntactic sugar in trait impls (Repro A).
    d.source(
        r#"trait Sink { fn put(let self, sink x: WasiFd) -> WasiFd; }
struct S {}
impl Sink for S { fn put(let self, sink x: WasiFd[Root("/")]) -> WasiFd[Root("/")] { sink x } }"#,
    );
    d.run(&["check", "m.sx"], TARGETS[1], None);

    // Overlapping impls with bare WasiFd vs WasiFd[Root("/")] rejected with E0227 (Repro B).
    d.source(
        r#"trait Tr[T] { fn go(let self) -> u32; }
struct S {}
impl Tr[WasiFd] for S { fn go(let self) -> u32 { 1u32 } }
impl Tr[WasiFd[Root("/")]] for S { fn go(let self) -> u32 { 2u32 } }"#,
    );
    d.run(&["check", "m.sx"], TARGETS[1], Some("E0227"));

    // Const-generic inference with branded WasiFd[Root("/in")].
    d.source(
        r#"fn f[const N: usize](inout s: WasiFd[Root("/in")], let a: [u8; N]) -> usize { a.len }
fn g(sink s: WasiFd[Root("/in")], let a: [u8; 4]) -> WasiFd[Root("/in")] {
    var fd = sink s;
    let _ = f(inout fd, a);
    sink fd
}"#,
    );
    d.run(&["check", "m.sx"], TARGETS[1], None);

    // Branded handle in non-host memory space and C ABI export rejected.
    d.source(r#"fn bad(sink x: WasiFd[Root("/in")]@enclave) -> WasiFd[Root("/in")]@enclave { sink x }"#);
    d.run(&["check", "m.sx"], TARGETS[1], Some("E0604"));
    d.source(r#"export "C" fn bad(sink x: WasiFd[Root("/in")]) -> WasiFd[Root("/in")] { sink x }"#);
    d.run(&["check", "m.sx"], TARGETS[1], Some("E0601"));
}

#[test]
fn authority_and_linearity() {
    let d = temp();
    d.grant(&format!(
        "{RW},{},{}",
        RW.replace('/', "/in"),
        RW.replace('/', "/out")
    ));
    let input = r#"WasiFd[Root("/in")]"#;
    d.source(&format!("fn leak(sink x:{input}){{}}"));
    d.run(&["check", "m.sx"], TARGETS[1], Some("E0301"));
    for (op, params, args) in [
        ("read_handle", ",inout b:MutSlice[u8]", "inout x,inout b"),
        ("write_handle", ",let b:Slice[u8]", "inout x,b"),
        ("close", "", "sink x"),
    ] {
        let mode = if op == "close" { "sink" } else { "inout" };
        for (root, fd, access, err) in [
            ("/out", input, "ReadWrite", "E0202"),
            ("/in", "WasiFd", "ReadWrite", "E0202"),
            ("/", input, "ReadWrite", "E0202"),
            ("/in", "u32", "ReadWrite", "E0202"),
            ("/in", input, "ReadOnly", "E0507"),
        ] {
            if access == "ReadOnly" && op != "write_handle" {
                continue;
            }
            d.source(&format!(r#"fn f(let fs:cap Fs[{access},Root("{root}")],{mode} x:{fd}{params})->u32{{match wasi_fd_{op}(fs,{args}){{Ok(_)=>0u32,Err(e)=>e}}}}"#));
            d.run(&["check", "m.sx"], TARGETS[1], Some(err));
        }
    }
}

#[test]
fn relay() {
    use std::{fs, path::PathBuf, process::Command};
    let package = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../benchmarks/wasi_fs_relay");
    let source = "wasi_sandbox_relay.sx";
    assert!(
        Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&package)
            .args(["fmt", "--check", source])
            .status()
            .unwrap()
            .success()
    );
    if !wasm_tools(true) {
        return;
    }
    let d = temp();
    for file in [source, "silex.toml"] {
        fs::copy(package.join(file), d.0.join(file)).unwrap();
    }
    d.run(
        &["build", ".", "--name", "wasi_fs_relay", "--emit=wasm"],
        TARGETS[1],
        None,
    );
    node(
        &d,
        r"
 const {WASI}=require('node:wasi'),fs=require('fs'),assert=require('node:assert/strict');
 const mod=new WebAssembly.Module(fs.readFileSync('wasi_fs_relay.wasm'));
 fs.mkdirSync('input');fs.mkdirSync('output');
 const wasi=new WASI({version:'preview1',preopens:{'/in':'input','/out':'output'}});
 const host=wasi.wasiImport;
 let closed=0;
 const instance=new WebAssembly.Instance(mod,{wasi_snapshot_preview1:{...host,
 fd_close(fd){closed++;return host.fd_close(fd)},
 fd_read(fd,p,n,out){new DataView(instance.exports.memory.buffer).setUint32(p+4,1,true);return host.fd_read(fd,p,n,out)},
 fd_write(fd,p,n,out){new DataView(instance.exports.memory.buffer).setUint32(p+4,1,true);return host.fd_write(fd,p,n,out)}
 }});
 wasi.initialize(instance);
 for(const [data,expected,status] of [['abc\n123\n','abc\n123\n',0],['abc\nxy','abc\n',28],['ab!x','',28],['a\x01b\n','',28],['','',0]]){
 fs.writeFileSync('input/data',data);
 closed=0;
 assert.equal(instance.exports.wasi_sandbox_relay(),status);
 assert.equal(closed,2);
 assert.deepEqual(fs.readdirSync('input'),['data']);
 assert.equal(fs.readFileSync('input/data','utf8'),data);
 assert.deepEqual(fs.readdirSync('output'),['copy']);
 assert.equal(fs.readFileSync('output/copy','utf8'),expected);
 }
 ",
    );
}
