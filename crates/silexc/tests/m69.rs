#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::{fs, process::Command};
use wasi::{Temp, temp};
const MODES: [&str; 2] = ["--dev", "--release"];
const PROGRAM: &str = r"
fn main(sink root:RootCap)->i32{
 let c=cap_clock(root);
 let r=cap_rng(root);
 let a=match clock_monotonic_ns(c){Ok(x)=>x,Err(_)=>0u64};
 let b=match clock_utc_secs(c){Ok(x)=>x,Err(_)=>0u64};
 var buf=[0u8;513];
 let ok=match rng_fill(r,inout buf[..]){Ok(_)=>true,Err(_)=>false};
 if a==0u64 || b==0u64 || !ok {return 1i32;}
 0i32
}";
fn build(d: &Temp, mode: &str, err: Option<&str>) -> String {
    d.run(
        &["build", "m.sx", mode, "--emit=exe", "--out", "out"],
        "",
        err,
    )
}
#[test]
fn native() {
    let d = temp();
    d.source(PROGRAM);
    d.grant("\"Clock\",\"Rng\"");
    for mode in MODES {
        build(&d, mode, None);
        assert!(Command::new(d.0.join("out/m")).status().unwrap().success());
    }
}

#[test]
fn sandbox() {
    let d = temp();
    d.source(PROGRAM);
    d.grant(r#""Clock","Rng","Sandbox""#);
    for mode in MODES {
        build(&d, mode, None);
        d.run(&["verify", "out/m", "--manifest", "silex.toml"], "", None);
        assert!(Command::new(d.0.join("out/m")).status().unwrap().success());
    }
}
#[test]
fn enclave() {
    let d = temp();
    d.grant(r#""Clock","Rng""#);
    let src = PROGRAM
        .replace("var buf=[0u8;513]", "var buf:[u8;513]@enclave=[0u8;513]")
        .replace("rng_fill(", "rng_fill_enclave(");
    for mode in MODES {
        d.source(&src);
        build(&d, mode, None);
        assert!(Command::new(d.0.join("out/m")).status().unwrap().success());
        d.source(&PROGRAM.replace("rng_fill(", "rng_fill_enclave("));
        build(&d, mode, Some("E0401"));
    }
}
#[test]
fn denied() {
    let d = temp();
    for mode in MODES {
        d.grant("");
        d.source(PROGRAM);
        build(&d, mode, Some("E0503"));
        d.grant(r#""Clock","Rng""#);
        for (from, to) in [
            ("clock_monotonic_ns(c)", "clock_monotonic_ns()"),
            ("clock_utc_secs(c)", "clock_utc_secs()"),
            ("clock_utc_secs(c)", "clock_utc_secs(r)"),
            ("rng_fill(r,", "rng_fill("),
        ] {
            d.source(&PROGRAM.replace(from, to));
            build(&d, mode, Some("E0502"));
        }
    }
}
#[test]
fn settings() {
    let d = temp();
    let manifest = r#"[policy]
capabilities = [
 "Clock", # comment
 "Rng",
]
[config]
num=42
flag=true
msg="a#b"
"#;
    fs::write(d.0.join("silex.toml"), manifest).unwrap();
    let src = r#"fn main(sink root:RootCap)->i32{
 let msg:Slice[u8]=config_str("msg");
 if config_bool("flag") && config_u64("num")==42u64 && msg[1]==35u8 {0i32}else{1i32}
 }"#;
    for mode in MODES {
        d.source(src);
        fs::write(d.0.join("silex.toml"), manifest).unwrap();
        let text = d.run(
            &[
                "build",
                "m.sx",
                mode,
                "--emit=exe",
                "--name",
                "my-app.2",
                "--out",
                "out",
                "--verbose",
            ],
            "",
            None,
        );
        assert!(
            text.contains("artifact_path") && text.matches("out/my-app.2").count() >= 2,
            "{text}"
        );
        assert!(
            Command::new(d.0.join("out/my-app.2"))
                .status()
                .unwrap()
                .success()
        );
        d.run(
            &["verify", "out/my-app.2", "--manifest", "silex.toml"],
            "",
            None,
        );
        fs::write(d.0.join("silex.toml"), manifest.replace("42", "43")).unwrap();
        d.run(
            &["verify", "out/my-app.2", "--manifest", "silex.toml"],
            "",
            Some("E0607"),
        );
        for key in ["missing", "flag"] {
            d.source(&src.replace("num", key));
            build(&d, mode, Some("E0512"));
        }
        for name in ["a..b", "../a", "a/b", "a b", "a\\b", ""] {
            d.run(
                &["build", "m.sx", mode, "--emit=exe", "--name", name],
                "",
                Some("E0506"),
            );
        }
    }
}
#[test]
fn hosted() {
    let d = temp();
    d.source(
        r#"test "entropy"(let root:RootCap){
 let c=cap_clock(root);let r=cap_rng(root);
 var b=[0u8;8];let _=rng_fill(r,inout b[..]);let _=clock_utc_secs(c);
 }"#,
    );
    for mode in MODES {
        d.grant(r#""Clock","Rng""#);
        d.run(&["test", "m.sx", mode], "", Some("E0503"));
        d.run(
            &["test", "m.sx", mode, "--allow-caps=Clock"],
            "",
            Some("E0503"),
        );
        d.run(&["test", "m.sx", mode, "--allow-caps=Clock,Rng"], "", None);
        d.grant(r#""Clock","Rng","Sandbox""#);
        d.run(&["test", "m.sx", mode, "--allow-caps=Clock,Rng"], "", None);
    }
}

fn vendor(d: &Temp, key: &str, grants: &str, edges: &str) {
    let dir = d.0.join("vendor").join(key);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("lib.sx"),
        format!("module {key}.lib pub fn f(){{}}"),
    )
    .unwrap();
    fs::write(
        dir.join("silex.toml"),
        format!("[policy]\ncapabilities=[{grants}]\n{edges}"),
    )
    .unwrap();
}
fn graph(d: &Temp, mode: &str, error: Option<&str>) {
    d.run(&["lock", "."], "", None);
    d.run(
        &[
            "build",
            "--locked",
            ".",
            mode,
            "--name",
            "m",
            "--emit=exe",
            "--out",
            "out",
        ],
        "",
        error,
    );
}
#[test]
fn narrowing() {
    let d = temp();
    d.source("fn main(sink root:RootCap){}");
    let clock = r#""Clock""#;
    let root = r#"[policy]
capabilities=["Clock","Rng"]
[dependencies]
a={path="vendor/a",capabilities=["Clock"]}
b={path="vendor/b",capabilities=["Clock"]}
c={path="vendor/c",capabilities=["Clock"]}
"#;
    fs::write(d.0.join("silex.toml"), root).unwrap();
    let edge = r#"[dependencies]
c={path="vendor/c",capabilities=["Clock"]}"#;
    for mode in MODES {
        vendor(&d, "a", clock, edge);
        vendor(&d, "b", clock, edge);
        vendor(&d, "c", clock, "");
        graph(&d, mode, None);
        vendor(&d, "b", clock, &edge.replace(clock, ""));
        graph(&d, mode, Some("E0503"));
        vendor(&d, "b", clock, &edge.replace(clock, r#""Clock","Rng""#));
        graph(&d, mode, Some("E0503"));
        vendor(&d, "b", "", edge);
        graph(&d, mode, Some("E0503"));
        vendor(&d, "b", clock, edge);
        vendor(
            &d,
            "c",
            clock,
            &edge.replace("c={", "a={").replace("vendor/c", "vendor/a"),
        );
        graph(&d, mode, Some("E0506"));
    }
    std::os::unix::fs::symlink("lib.sx", d.0.join("vendor/b/link.sx")).unwrap();
    d.run(&["lock", "."], "", Some("E0506"));
}
#[test]
fn aliases() {
    let d = temp();
    let manifest = r#"[policy]
capabilities=["Fs[ReadOnly, @policy_root]","Net[Listen(@addr)]"]
[policy_aliases]
addr="127.0.0.1:8080"
policy_root="/etc/silex/policy"
[dependencies.b]
path="vendor/b"
aliases=["policy_root"]
capabilities=[
 "Fs[ReadOnly, @policy_root]", # grant
]
"#;
    vendor(&d, "b", r#""Fs[ReadOnly, @policy_root]""#, "");
    fs::write(
        d.0.join("vendor/b/lib.sx"),
        "module b.lib pub fn f(let c:cap Fs[ReadOnly,@policy_root]){}",
    )
    .unwrap();
    d.source("import b.lib {f}; fn main(sink root:RootCap){let c:cap Fs[ReadOnly,@policy_root]=cap_fs(root);f(c);let n:cap Net[Listen(@addr)]=cap_net(root);}");
    for mode in MODES {
        fs::write(d.0.join("silex.toml"), manifest).unwrap();
        graph(&d, mode, None);
        fs::write(
            d.0.join("silex.toml"),
            manifest.replace("aliases=[\"policy_root\"]", "aliases=[]"),
        )
        .unwrap();
        graph(&d, mode, Some("E0506"));
    }
    for args in [
        &["fmt", "m.sx", "vendor/b/lib.sx"][..],
        &["fmt", "--check", "m.sx", "vendor/b/lib.sx"],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&d.0)
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
    }
}
#[test]
fn sandbox_entropy_boundary() {
    let d = temp();
    let src = format!(
        "{}\n{}\n{}\n{}",
        silex_codegen_mlir::SANDBOX_RUNTIME,
        silex_codegen_mlir::CLOCK_RUNTIME,
        silex_codegen_mlir::RNG_RUNTIME,
        r"
int main(int argc,char **argv){
 (void)argv;
 uint8_t p[]={2,argc==1?4:0,0,0};
 for(unsigned v=0;v<4;v++)for(unsigned bits=0;bits<256;bits++){
 uint8_t header[]={v,bits,0,0};
 if((validate(header,4)==0)!=((v==1&&bits<4)||(v==2&&bits<8)))return 10;
 for(size_t n=0;n<4;n++)if(!validate(header,n))return 11;
 }
 if(__silex_sandbox_init(p,sizeof p))return 126;
 uint64_t t;
 if(__silex_clock_monotonic_ns(&t)||__silex_clock_utc_secs(&t))return 12;
 uint8_t b[513];
 if(__silex_rng_fill(b,0))return 13;
 int e=__silex_rng_fill(b,sizeof b);
#ifdef __linux__
 if(argc!=1)return e==EPERM?0:14;
#endif
 return e;
}"
    );
    compile_probe(&d, &src);
    for args in [vec![], vec!["without-rng"]] {
        let status = Command::new(d.0.join("probe"))
            .args(&args)
            .status()
            .unwrap();
        assert!(status.success(), "{args:?} {status}");
    }
}
fn compile_probe(d: &Temp, src: &str) {
    fs::write(d.0.join("probe.c"), src).unwrap();
    let status = Command::new("clang")
        .current_dir(&d.0)
        .args([
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            if cfg!(target_os = "macos") {
                "-D_DARWIN_C_SOURCE"
            } else {
                "-D_GNU_SOURCE"
            },
            "probe.c",
            "-o",
            "probe",
        ])
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn test_authority() {
    let d = temp();
    d.grant(r#""Clock","Rng""#);
    d.source(&format!(r#"{PROGRAM} test "pure" {{}}"#));
    for mode in MODES {
        d.run(&["test", mode, "m.sx"], "", None);
    }
    d.source(r#"fn w(){} test "spawn"(let root:RootCap){let t=cap_thread(root);let h=thread_spawn(t,w);thread_join(sink h);}"#);
    for mode in MODES {
        d.grant("");
        d.run(
            &["test", mode, "m.sx", "--allow-caps=Thread"],
            "",
            Some("E0503"),
        );
        d.grant(r#""Thread""#);
        d.run(&["test", mode, "m.sx", "--allow-caps=Thread"], "", None);
        d.run(
            &["test", mode, "m.sx", "--allow-caps=Net"],
            "",
            Some("E0506"),
        );
    }
}

#[test]
fn runtime_errors() {
    let d = temp();
    let hooks = r"
#include <sys/random.h>
#include <errno.h>
#include <time.h>
#include <string.h>
static int calls;
static int fake_clock(clockid_t id,struct timespec *ts){
 (void)id;
 if(!calls++){errno=EACCES;return -1;}
 ts->tv_sec=-1;ts->tv_nsec=0;return 0;
}
#define clock_gettime fake_clock
#ifdef __APPLE__
static int fake_entropy(void *buf,size_t len){
 if(len>256)return -1;
 memset(buf,42,len);
 if(calls++){errno=EINTR;return -1;}
 return 0;
}
#define getentropy fake_entropy
#else
static ssize_t fake_random(void *buf,size_t len,unsigned flags){
 if(flags||len<256)return -1;
 switch(calls++){
 case 0:errno=EINTR;return -1;
 case 1:memset(buf,42,256);return 256;
 case 2:errno=EACCES;return -1;
 default:return 0;
 }
}
#define getrandom fake_random
#endif
";
    let body = r"
int main(void){
 uint64_t t=7;
 if(__silex_clock_utc_secs(&t)!=EACCES||__silex_clock_utc_secs(&t)!=22)return 1;
 calls=0;
 if(__silex_clock_monotonic_ns(&t)!=EACCES||__silex_clock_monotonic_ns(&t)!=22||t!=7)return 2;
 calls=0;
 uint8_t buf[513]={0};
 if(__silex_rng_fill(buf,0)||calls)return 3;
 int err=__silex_rng_fill_enclave(buf,sizeof buf);
#ifdef __APPLE__
 if(err!=EINTR||calls!=2)return 4;
#else
 if(err!=EACCES||calls!=3)return 5;
 if(__silex_rng_fill(buf,sizeof buf)!=EIO||calls!=4)return 6;
#endif
 for(size_t i=0;i<sizeof buf;i++)if(buf[i])return 7;
 return 0;
}
";
    compile_probe(
        &d,
        &[
            hooks,
            silex_codegen_mlir::CLOCK_RUNTIME,
            silex_codegen_mlir::RNG_RUNTIME,
            body,
        ]
        .join("\n"),
    );
    assert!(Command::new(d.0.join("probe")).status().unwrap().success());
}
#[test]
fn isolated_units() {
    let d = temp();
    d.source("fn main(sink root:RootCap){}");
    for mode in MODES {
        for (caps, clock, rng) in [
            ("", false, false),
            (r#""Clock""#, true, false),
            (r#""Rng""#, false, true),
        ] {
            d.grant(caps);
            build(&d, mode, None);
            let bytes = fs::read(d.0.join("out/m")).unwrap();
            for (prefix, present) in [("__silex_clock_", clock), ("__silex_rng_", rng)] {
                assert_eq!(
                    bytes.windows(prefix.len()).any(|b| b == prefix.as_bytes()),
                    present
                );
            }
            d.run(&["verify", "out/m", "--manifest", "silex.toml"], "", None);
        }
    }
}
#[test]
fn scoped_edges() {
    let d = temp();
    d.source("fn main(sink root:RootCap){}");
    for mode in MODES {
        for (parent, child) in [
            (
                r#"Fs[ReadWrite, Root("/data")]"#,
                r#"Fs[ReadOnly, Root("/data/child")]"#,
            ),
            ("Net", r#"Net[Listen("127.0.0.1:8000")]"#),
        ] {
            let manifest = format!(
                "[policy]\ncapabilities=[{parent:?}]\n[dependencies]\na={{path=\"vendor/a\",capabilities=[{parent:?}]}}\nb={{path=\"vendor/b\",capabilities=[{child:?}]}}"
            );
            fs::write(d.0.join("silex.toml"), manifest).unwrap();
            let edge = format!("[dependencies]\nb={{path=\"vendor/b\",capabilities=[{child:?}]}}");
            vendor(&d, "a", &format!("{parent:?}"), &edge);
            vendor(&d, "b", &format!("{child:?}"), "");
            graph(&d, mode, None);
            vendor(
                &d,
                "a",
                &format!("{parent:?}"),
                &edge
                    .replace("/data/child", "/database")
                    .replace("8000", "8001"),
            );
            graph(&d, mode, Some("E0503"));
        }
    }
}

#[test]
fn locked_service() {
    let d = temp();
    fs::write(
        d.0.join("silex.toml"),
        r#"[dependencies]
b={path="vendor/b",capabilities=["Declassify"]}"#,
    )
    .unwrap();
    for mode in MODES {
        vendor(&d, "b", r#""Declassify""#, "");
        d.source("fn main(sink root:RootCap){}");
        graph(&d, mode, Some("E0503"));
        fs::write(
            d.0.join("vendor/b/lib.sx"),
            "module b.lib pub fn f(let r:RootCap){let d=cap_declassify(r);}",
        )
        .unwrap();
        d.source("import b.lib {f};fn main(sink root:RootCap){f(root);}");
        graph(&d, mode, None);
        d.run(&["verify", "out/m", "--manifest", "silex.toml"], "", None);
        d.source("import b.lib {f};test \"no delegation\"(let root:RootCap){f(root);}");
        d.run(
            &["test", "--locked", ".", mode, "--allow-caps=Clock"],
            "",
            Some("E0503"),
        );
    }
}

#[test]
fn c_artifacts() {
    let d = temp();
    d.source(r#"export "C" fn value()->u64{42u64}"#);
    for mode in MODES {
        d.run(
            &[
                "build",
                "m.sx",
                mode,
                "--name",
                "my-lib",
                "--emit=staticlib,c-header",
                "--out",
                "out",
            ],
            "",
            None,
        );
        assert!(d.0.join("out/libmy_lib.a").is_file());
        assert!(d.0.join("out/my_lib.h").is_file());
    }
}
