#![forbid(unsafe_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::{fs, path::PathBuf, process::Command};
use wasi::*;
const READ: &str = r#"export "C" fn read(let fs:cap Fs[ReadOnly, Root("/")],let fd:u32,inout buf:MutSlice[u8]@host)->usize{
match wasi_fd_read(fs,fd,inout buf){Ok(n)=>n,Err(e)=>1000usize+(e as usize)}
}"#;
const WRITE: &str = r#"export "C" fn write(let fs:cap Fs[ReadWrite, Root("/")],let fd:u32,let buf:Slice[u8]@host)->usize{
match wasi_fd_write(fs,fd,buf){Ok(n)=>n,Err(e)=>1000usize+(e as usize)}
}"#;
#[test]
fn target_and_ownership() {
    let d = temp();
    d.grant(RW);
    d.source("fn leak(sink fd:WasiFd) {}");
    for t in ["", TARGETS[0]] {
        d.run(&["check", "m.sx"], t, Some("E0604"));
    }
    d.run(&["check", "m.sx"], TARGETS[1], Some("E0301"));
}

fn build() -> Temp {
    let d = temp();
    let package = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../benchmarks/wasi_fs");
    for file in ["silex.toml", "wasi_file_io.sx"] {
        fs::copy(package.join(file), d.0.join(file)).unwrap();
    }
    let module = "module wasi_fs.m\nimport wasi_fs.wasi_file_io {read_file_into,write_file_all};";
    fs::write(d.0.join("m.sx"), format!("{module}\n{API} {READ} {WRITE}")).unwrap();
    d.run(
        &["build", ".", "--name", "wasi_fs", "--emit=wasm"],
        TARGETS[1],
        None,
    );
    d
}
#[test]
fn hostile_host() {
    if !wasm_tools(true) {
        return;
    }
    let d = build();
    node(
        &d,
        r"
const assert=require('node:assert/strict');
const mod=new WebAssembly.Module(require('fs').readFileSync('wasi_fs.wasm'));
assert.deepEqual(WebAssembly.Module.imports(mod).map(i=>i.name).sort(),['fd_close','fd_read','fd_write','path_open']);
let fd=7,opens=0,closed=[],err=0,closeErr=0,ioErr=0,zero=false,counts=[],read=false;
function stream(isRead){return (f,i,n,s)=>{
 assert.equal(f,7);assert.equal(isRead,read);assert.equal(n,1);
 const len=v.getUint32(i+4,true);
 counts.push([v.getUint32(i,true),len]);
 v.setUint32(s,zero?0:Math.min(len,2),true);
 return ioErr;
}}
const {exports:x}=new WebAssembly.Instance(mod,{wasi_snapshot_preview1:{
 path_open(dir,flags,p,l,of,rights,inherit,ff,s){
  opens++;
  assert.deepEqual([dir,flags,of,rights,inherit,ff],[3,0,read?0:9,read?2n:64n,0n,0]);
  assert.equal(v.getUint32(s,true),0xffffffff);
  if(fd!==null)v.setUint32(s,fd,true);
  return err;
 },
 fd_close(f){closed.push(f);return closeErr;},
 fd_read:stream(true),fd_write:stream(false)
}});
const v=new DataView(x.memory.buffer);
for(const f of [3,7,-1]){
 assert.equal(x.write(f,1024,1),1008);assert.equal(x.read(f,1024,1),1008);
}
function run(path){
 const b=Buffer.from(path);new Uint8Array(x.memory.buffer,1024,b.length).set(b);
 return read?x.get(1024,b.length,8192,5):x.put(1024,b.length,8192,5);
}
for(const path of ['', '..','../a','a/..','a/../b','.','./a','a/.','a/./b','/a','a/','a//b','a\\b','C:a','a\0b','x'.repeat(4097)]){
 assert.equal(run(path),28,path);
}
// Invalid foreign slices trap at the export boundary, before the intrinsic.
assert.throws(()=>x.put(-2,4,8192,5),WebAssembly.RuntimeError);
assert.equal(x.put(-1,0,8192,5),28);
assert.equal(opens,0);
fd=null;assert.equal(run('a'),61);
err=76;assert.equal(run('a'),76);err=0;
closeErr=12;
for(fd of [0,1,2])assert.equal(run('a'),8);
assert.deepEqual(closed,[0,1,2]);
fd=7;
assert.equal(run('a'),12);closeErr=0;
for(const path of ['.hidden','a..b','a/.foo','sub/file.txt','...','x'.repeat(4096)]){
 counts=[];assert.equal(run(path),0);
 assert.deepEqual(counts,[[8192,5],[8194,3],[8196,1]]);
}
zero=true;assert.equal(run('a'),61);
read=true;assert.equal(run('a'),0);zero=false;
counts=[];assert.equal(run('a'),5);assert.deepEqual(counts,[[8192,5],[8194,3],[8196,1]]);
ioErr=33;assert.equal(run('a'),1033);read=false;assert.equal(run('a'),33);
assert.equal(closed.length,opens-2);
",
    );
}

#[test]
fn real_files() {
    if !wasm_tools(true) {
        return;
    }
    let d = build();
    fs::create_dir(d.0.join("sub")).unwrap();
    node(
        &d,
        r"
const {WASI}=require('node:wasi');
const wasi=new WASI({version:'preview1',preopens:{'/':process.cwd()}});
const mod=new WebAssembly.Module(require('fs').readFileSync('wasi_fs.wasm'));
const instance=new WebAssembly.Instance(mod,{wasi_snapshot_preview1:wasi.wasiImport});
wasi.initialize(instance);
require('node:assert/strict').equal(instance.exports.roundtrip(),0);
",
    );
    assert_eq!(fs::read(d.0.join("sub/f.a")).unwrap(), [42, 43]);
}

#[cfg(unix)]
#[test]
fn wasmtime_confinement() {
    if !wasm_tools(false) {
        return;
    }
    match Command::new("wasmtime").arg("--version").output() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            assert_ne!(
                std::env::var("SILEX_REQUIRE_WASMTIME").as_deref(),
                Ok("1"),
                "wasmtime unavailable"
            );
            eprintln!("skipping Wasmtime confinement test because wasmtime is unavailable");
            return;
        }
        result => assert!(result.unwrap().status.success()),
    }
    let d = build();
    let root = d.0.join("root");
    fs::create_dir_all(root.join("sub")).unwrap();
    let run = || {
        let o = Command::new("wasmtime")
            .current_dir(&d.0)
            .args(["run", "--dir=root", "--invoke", "roundtrip", "wasi_fs.wasm"])
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout)
            .unwrap()
            .trim()
            .parse::<u32>()
            .unwrap()
    };
    assert_eq!(run(), 0);
    assert_eq!(fs::read(root.join("sub/f.a")).unwrap(), [42, 43]);

    // 1. Final-component symlink must be rejected because dirflags = 0 (O_NOFOLLOW).
    fs::write(root.join("target.a"), b"final-target").unwrap();
    fs::remove_file(root.join("sub/f.a")).unwrap();
    std::os::unix::fs::symlink("../target.a", root.join("sub/f.a")).unwrap();
    assert_ne!(run(), 0);
    assert_eq!(fs::read(root.join("target.a")).unwrap(), b"final-target");

    // 2. Intermediate-directory symlink escaping preopen root must be rejected by Wasmtime.
    fs::remove_dir_all(root.join("sub")).unwrap();
    fs::create_dir_all(d.0.join("outside")).unwrap();
    fs::write(d.0.join("outside/f.a"), b"protected").unwrap();
    std::os::unix::fs::symlink("../outside", root.join("sub")).unwrap();
    assert_ne!(run(), 0);
    assert_eq!(fs::read(d.0.join("outside/f.a")).unwrap(), b"protected");
}

#[test]
fn opaque_containers() {
    let d = temp();
    d.grant(RW);
    let decl = "linear struct Holder{fd:WasiFd} linear enum File{Open(WasiFd),Closed} linear struct Wrap[T]{value:T}";
    for ty in [
        "WasiFd",
        "Holder",
        "File",
        "Wrap[WasiFd]",
        "Wrap[File]",
        "Result[WasiFd,u32]",
    ] {
        for (src, err) in [
            (format!("fn f(sink x:{ty}){{}}"), "E0301"),
            (format!("fn f(copy x:{ty}){{}}"), "E0213"),
            (
                format!("fn f(sink x:{ty},sink y:{ty}){{var z=sink x;z=sink y;}}"),
                "E0303",
            ),
            (format!("export \"C\" fn f(let x:{ty}){{}}"), "E0601"),
            (
                format!("fn f(let x:{ty})->i64{{bitcast_u64_to_i64(x)}}"),
                "E0202",
            ),
        ] {
            d.source(&format!("{decl} {src}"));
            d.run(&["check", "m.sx"], TARGETS[1], Some(err));
        }
        for space in ["gpu", "enclave", "dma_shared"] {
            d.source(&format!("{decl} fn f(let x:{ty}@{space}){{}}"));
            d.run(&["check", "m.sx"], TARGETS[1], Some("E0604"));
        }
    }
    for (src, err) in [
        ("struct Plain{fd:WasiFd}", "E0307"),
        ("enum Choice{Open(WasiFd),Closed}", "E0307"),
        (
            "struct Generic[T]{v:T} fn f(sink x:Generic[WasiFd]){}",
            "E0307",
        ),
        (
            "enum Maybe[T]{Some(T),None} fn f(sink x:Maybe[WasiFd]){}",
            "E0307",
        ),
        ("fn f(let x:WasiFd)->u32{x as u32}", "E0202"),
        ("fn f(let x:WasiFd)->u32{x.fd}", "E02"),
        ("fn f()->WasiFd{WasiFd{}}", "E02"),
        ("fn f(let x:[WasiFd;2]){}", "E0310"),
        (
            r#"fn f(let fs:cap Fs[ReadOnly,Root("/")],sink x:WasiFd){wasi_fd_close(fs,sink x);wasi_fd_close(fs,sink x);}"#,
            "E0302",
        ),
    ] {
        d.source(src);
        d.run(&["check", "m.sx"], TARGETS[1], Some(err));
    }
}
#[test]
fn policies() {
    let d = temp();
    let src = r#"fn f(let fs:cap Fs[ReadWrite,Root("/")],let p:Slice[u8])->Result[WasiFd,u32]{wasi_path_open_create(fs,3u32,p)}"#;
    d.source(src);
    d.grant(&RW.replace("ReadWrite", "ReadOnly"));
    d.run(&["check", "m.sx"], TARGETS[1], Some("E0503"));
    d.grant(RW);
    for target in ["", TARGETS[0]] {
        d.run(&["check", "m.sx"], target, Some("E0604"));
    }
    d.source(&src.replace("ReadWrite", "ReadOnly"));
    d.run(&["check", "m.sx"], TARGETS[1], Some("E0507"));
    let narrow = src
        .replace('/', "/sub")
        .replace("WasiFd", r#"WasiFd[Root("/sub")]"#);
    for bad in [narrow.replace("open_create", "open_ro"), narrow] {
        d.source(&bad);
        d.run(&["check", "m.sx"], TARGETS[1], Some("E0503"));
    }
    for space in ["enclave", "dma_shared", "gpu"] {
        d.source(&src.replace("Slice[u8]", &format!("Slice[u8]@{space}")));
        d.run(&["check", "m.sx"], TARGETS[1], Some("E0604"));
    }
    d.source(
        r#"fn f(let fs:cap Fs[ReadOnly,Root("/")],let p:Slice[u8]){wasi_path_open_ro(fs,3u32,p);}"#,
    );
    d.run(&["check", "m.sx"], TARGETS[1], Some("E0309"));
    d.source(
        r#"fn f(let fs:cap Fs[ReadOnly,Root("/")],inout fd:WasiFd,let b:Slice[u8])->Result[usize,u32]{wasi_fd_write_handle(fs,inout fd,b)}"#,
    );
    d.run(&["check", "m.sx"], TARGETS[1], Some("E0507"));
}

#[test]
fn dependency_grants() {
    let d = temp();
    d.source(
        r#"import b.lib {open_write};
export "C" fn run(let fs:cap Fs[ReadWrite,Root("/")],let p:Slice[u8])->u32{
    let r = open_write(fs,p);
    match sink r{
        Ok(fd)=>match wasi_fd_close(fs,sink fd){Ok(_)=>0u32,Err(e)=>e},
        Err(e)=>e
    }
}"#,
    );
    fs::create_dir_all(d.0.join("vendor/b")).unwrap();
    fs::write(
        d.0.join("vendor/b/lib.sx"),
        r#"module b.lib
pub fn open_write(let fs:cap Fs[ReadWrite,Root("/")],let p:Slice[u8])->Result[WasiFd,u32]{
    wasi_path_open_create(fs,3u32,p)
}"#,
    )
    .unwrap();
    for (own, edge) in [("", RW), (RW, ""), (RW, RW)] {
        fs::write(
            d.0.join("vendor/b/silex.toml"),
            format!("[policy]\ncapabilities=[{own}]"),
        )
        .unwrap();
        fs::write(
            d.0.join("silex.toml"),
            format!(
                "[policy]\ncapabilities=[{RW}]\n[dependencies]\nb={{path=\"vendor/b\",capabilities=[{edge}]}}\n"
            ),
        )
        .unwrap();
        d.run(&["lock", "."], "", None);
        d.run(
            &["build", "--locked", ".", "--emit=llvm-ir"],
            TARGETS[1],
            (own.is_empty() || edge.is_empty()).then_some("E0503_MANIFEST_CAP_DENIED"),
        );
    }
    if wasm_tools(false) {
        d.run(&["build", "--locked", ".", "--emit=wasm"], TARGETS[1], None);
    }
}
