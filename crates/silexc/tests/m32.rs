#![forbid(unsafe_code)]
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

const BIN: &str = env!("CARGO_BIN_EXE_silexc");
const TARGETS: [&str; 2] = ["wasm32-unknown-unknown", "wasm32-wasip1"];
struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn temp() -> Temp {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!(
            "silex-m32-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
    fs::create_dir_all(&p).unwrap();
    Temp(p)
}
impl Temp {
    fn source(&self, s: &str) {
        fs::write(self.0.join("m.sx"), format!("module m {s}")).unwrap();
    }
    fn grant(&self, caps: &str) {
        fs::write(
            self.0.join("silex.toml"),
            format!(
                "[package]\nname = \"m\"\nversion = \"0.1.0\"\n[policy]\ncapabilities = [{caps}]\n"
            ),
        )
        .unwrap();
    }
    fn run(&self, args: &[&str], target: &str, error: Option<&str>) -> String {
        let mut cmd = Command::new(BIN);
        cmd.current_dir(&self.0)
            .env("TMPDIR", &self.0)
            .args(args)
            .arg("--diag=json");
        if !target.is_empty() {
            cmd.args(["--target", target]);
        }
        let o = cmd.output().unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert_eq!(o.status.success(), error.is_none(), "{cmd:?} {text}");
        if let Some(e) = error {
            assert!(text.contains(e), "{e} {text}");
        }
        text
    }
}
const BOTH: &str = r#""Clock", "Rng""#;
const RW: &str = r#""Fs[ReadWrite, Root(\"/\")]""#;
const READ: &str = r#"export "C" fn read(let fs:cap Fs[ReadOnly, Root("/")],let fd:u32,inout buf:MutSlice[u8]@host)->usize{
match wasi_fd_read(fs,fd,inout buf){Ok(n)=>n,Err(e)=>1000usize+(e as usize)}
}"#;
const WRITE: &str = r#"export "C" fn write(let fs:cap Fs[ReadWrite, Root("/")],let fd:u32,let buf:Slice[u8]@host)->usize{
match wasi_fd_write(fs,fd,buf){Ok(n)=>n,Err(e)=>1000usize+(e as usize)}
}"#;
#[test]
fn authority() {
    let d = temp();
    let args = ["check", "m.sx"];
    d.source(&format!("{READ} {WRITE}"));
    d.grant(RW);
    d.run(&args, TARGETS[1], None);
    d.grant(BOTH);
    d.run(&args, TARGETS[1], Some("E0503_MANIFEST_CAP_DENIED"));
}
fn wasm_tools(node: bool) -> bool {
    for (tool, args) in [
        ("node", &["--version"][..]),
        ("wasm-ld", &["--version"]),
        (
            "clang",
            &[
                "--target=wasm32-wasip1",
                "-x",
                "c",
                "-c",
                "/dev/null",
                "-o",
                "/dev/null",
            ],
        ),
    ] {
        if tool == "node" && !node {
            continue;
        }
        if !Command::new(tool)
            .args(args)
            .output()
            .is_ok_and(|o| o.status.success())
        {
            assert_ne!(
                std::env::var("SILEX_REQUIRE_WASM_TOOLS").as_deref(),
                Ok("1"),
                "{tool} unavailable"
            );
            eprintln!("skipping WASM execution because {tool} is unavailable");
            return false;
        }
    }
    true
}
#[test]
fn node_host() {
    if !wasm_tools(true) {
        return;
    }
    let d = temp();
    d.grant(RW);
    d.source(&format!("{READ} {WRITE}"));
    d.run(&["build", "m.sx", "--emit=wasm"], TARGETS[1], None);
    let script = r"
const assert=require('node:assert/strict');
const mod=new WebAssembly.Module(require('fs').readFileSync('m.wasm'));
assert.deepEqual(WebAssembly.Module.imports(mod).map(i=>i.name).sort(),['fd_read','fd_write']);
let count,errno,len,received;
const host=read=>(fd,i,num,s)=>{
 const v=new DataView(x.memory.buffer);
 assert.equal(fd,read?0:1);
 assert.equal(num,1);
 assert.equal(i%8,0);
 assert.equal(s%4,0);
 assert.ok(s+4<=i||s>=i+8);
 assert.equal(v.getUint32(s,true),0xffffffff);
 assert.equal(v.getUint32(i,true),1024);
 assert.equal(v.getUint32(i+4,true),len);
 const buf=new Uint8Array(x.memory.buffer,1024,len);
 if(count<=len){
   if(read)buf.set([11,22,33,44].slice(0,count));
   else received=[...buf.slice(0,count)];
 }
 v.setUint32(i+4,0xffffffff,true);
 if(count!==null)v.setUint32(s,count,true);
 return errno;
};
const {exports:x}=new WebAssembly.Instance(mod,{wasi_snapshot_preview1:{fd_read:host(true),fd_write:host(false)}});
for(const [length,n,e,result] of [[4,2,0,2],[4,4,0,4],[4,0,0,0],[0,0,0,0],[0,null,0,1061],[4,null,0,1061],[4,5,0,1061],[4,0x80000000,0,1061],[4,8,37,1037],[4,null,38,1038]]){
 len=length;count=n;errno=e;
 assert.equal(x.read(0,1024,len),result);
 assert.equal(x.write(1,1024,len),result);
 if(result<=len)assert.deepEqual(received,[11,22,33,44].slice(0,n));
}
";
    let out = Command::new("node")
        .current_dir(&d.0)
        .args(["-e", script])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
#[test]
fn policies_and_targets() {
    let d = temp();
    let args = ["check", "m.sx"];
    let wasi = TARGETS[1];
    let denied = Some("E0503_MANIFEST_CAP_DENIED");
    let unsupported = Some("E0604_UNSUPPORTED_TARGET");
    d.source(READ);
    d.run(&args, wasi, denied);
    d.grant(&RW.replace("ReadWrite", "ReadOnly"));
    d.run(&args, wasi, None);
    d.source(WRITE);
    d.run(&args, wasi, denied);
    d.source(r#"export "C" fn unused(let fs:cap Fs[ReadWrite,Root("/")]){}"#);
    d.run(&args, wasi, denied);
    d.grant(RW);
    d.source(&READ.replace("ReadOnly", "ReadWrite"));
    d.run(&args, wasi, None);
    d.source(&WRITE.replace("ReadWrite", "ReadOnly"));
    d.run(&args, wasi, Some("E0507_CAP_ESCALATION"));
    d.source("fn bare(let fs:cap Fs){}");
    d.run(&args, wasi, Some("E0509"));
    for src in [READ, WRITE] {
        d.source(src);
        for target in [TARGETS[0], "", "thumbv7em-none-eabihf"] {
            d.run(&args, target, unsupported);
        }
        d.source(&src.replace('/', "/models"));
        d.run(&args, wasi, Some("E0507"));
        for space in ["@enclave", "@dma_shared"] {
            d.source(&src.replace("@host", space));
            d.run(&args, wasi, unsupported);
        }
        d.source(&src.replace("[u8]", "[u32]"));
        d.run(&args, wasi, Some("TYPE_MISMATCH"));
    }
    d.source(&READ.replace("MutSlice", "Slice"));
    d.run(&args, wasi, Some("TYPE_MISMATCH"));
    d.source(&WRITE.replace("let buf:Slice", "inout buf:MutSlice"));
    d.run(&args, wasi, Some("TYPE_MISMATCH"));
}
#[test]
fn dependency_grants() {
    let d = temp();
    d.source(r#"import b.lib {read}; export "C" fn consume(let fs:cap Fs[ReadOnly,Root("/")],inout buf:MutSlice[u8]@host)->usize{read(fs,7u32,inout buf)}"#);
    fs::create_dir_all(d.0.join("vendor/b")).unwrap();
    fs::write(
        d.0.join("vendor/b/lib.sx"),
        format!("module b.lib {}", READ.replace(r#"export "C""#, "pub")),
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
                r#"[policy]
capabilities=[{RW}]
[dependencies]
b={{path="vendor/b",capabilities=[{edge}]}}"#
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

#[test]
fn read_preserves_length_on_both_paths() {
    let d = temp();
    d.grant(RW);
    d.source(
        r#"fn read(let fs:cap Fs[ReadOnly,Root("/")],inout buf:MutSlice[u8])->usize
        requires buf.len>0 ensures buf.len>0 {
        match wasi_fd_read(fs,0u32,inout buf){Ok(n)=>n,Err(e)=>0usize}
    }"#,
    );
    d.run(&["build", "m.sx", "--emit=llvm-ir"], TARGETS[1], None);
    let ll = fs::read_to_string(d.0.join("m.ll")).unwrap();
    assert!(ll.contains(r#""wasm-import-name"="fd_read""#));
    assert!(!ll.contains("fd_write"));
}
