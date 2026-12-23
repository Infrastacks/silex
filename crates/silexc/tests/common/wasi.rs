#![forbid(unsafe_code)]
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

const BIN: &str = env!("CARGO_BIN_EXE_silexc");
pub const TARGETS: [&str; 2] = ["wasm32-unknown-unknown", "wasm32-wasip1"];
pub struct Temp(pub PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
pub fn temp() -> Temp {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!(
            "silex-wasi-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
    fs::create_dir_all(&p).unwrap();
    Temp(p)
}
impl Temp {
    pub fn source(&self, s: &str) {
        fs::write(self.0.join("m.sx"), format!("module m {s}")).unwrap();
    }
    pub fn grant(&self, caps: &str) {
        fs::write(
            self.0.join("silex.toml"),
            format!(
                "[package]\nname = \"m\"\nversion = \"0.1.0\"\n[policy]\ncapabilities = [{caps}]\n"
            ),
        )
        .unwrap();
    }
    pub fn run(&self, args: &[&str], target: &str, error: Option<&str>) -> String {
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
pub fn node(d: &Temp, script: &str) {
    let o = Command::new("node")
        .current_dir(&d.0)
        .args(["-e", script])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}
pub fn wasm_tools(node: bool) -> bool {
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

pub const RW: &str = r#""Fs[ReadWrite, Root(\"/\")]""#;

pub const API: &str = r#"
export "C" fn put(let fs:cap Fs[ReadWrite,Root("/")],let path:Slice[u8],let data:Slice[u8])->u32 {
match write_file_all(fs,3u32,path,data){Ok(_)=>0u32,Err(e)=>e}
}
export "C" fn get(let fs:cap Fs[ReadOnly,Root("/")],let path:Slice[u8],inout buf:MutSlice[u8])->usize {
match read_file_into(fs,3u32,path,inout buf){Ok(n)=>n,Err(e)=>1000usize+(e as usize)}
}
export "C" fn roundtrip(let reader:cap Fs[ReadOnly,Root("/")],let fs:cap Fs[ReadWrite,Root("/")])->u32 {
 let path=[115u8,117u8,98u8,47u8,102u8,46u8,97u8];
 let data=[42u8,43u8];
 match write_file_all(fs,3u32,path[..],data[..]){Ok(_)=>{},Err(e)=>return e};
 var out=[0u8;4];
 let buf:MutSlice[u8]=out[..];
 let n=match read_file_into(reader,3u32,path[..],inout buf){Ok(n)=>n,Err(e)=>return e};
 if n!=2usize || buf[0]!=42u8 || buf[1]!=43u8 {return 99u32;}
 0u32
}
"#;
