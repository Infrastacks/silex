use std::{fs, process::Command};
#[test]
fn native_parity_and_guards() {
    let dir = std::env::temp_dir().join(format!("silex-m9-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&dir)
            .args(args)
            .output()
            .unwrap()
    };
    fs::write(
        dir.join("sample.sx"),
        r#"module sample
 type Positive=u64 where self>0;
 export "C" fn sum(let s:Slice[u8])->u64{
 var n:u64=0;
 for i in 0..s.len {n=n+(s[i] as u64);}
 n
 }
 export "C" fn scan(let s:Slice[u8])->u64{
 var n:u64=0;var pos:usize=0;
 while pos<s.len{n=n+(s[pos] as u64);pos=pos+1;}
 n
 }
 export "C" fn positive()->Positive{1u64}
 "#,
    )
    .unwrap();
    fs::write(
        dir.join("main.c"),
        r"#include <stdint.h>
 extern uint64_t sum(const uint8_t*,uint64_t),scan(const uint8_t*,uint64_t),positive(void);
 int main(void){uint8_t s[]={1,2,4};return sum(s,3)!=7||scan(s,3)!=7||sum(s,0)!=0||positive()!=1;}",
    )
    .unwrap();
    for profile in ["--dev", "--release"] {
        let out = run(&["build", "sample.sx", profile, "--emit=ir,obj,llvm-ir,mlir"]);
        assert!(out.status.success(), "{out:?}");
        let ir = fs::read_to_string(dir.join("sample.sx.ir")).unwrap();
        assert_eq!(ir.matches("elidable: true").count(), 2, "{ir}");
        assert!(!ir.contains("reason: Bounds"), "{ir}");
        assert!(
            Command::new("cc")
                .current_dir(&dir)
                .args(["main.c", "sample.o", "-o", "app"])
                .status()
                .unwrap()
                .success()
        );
        assert!(Command::new(dir.join("app")).status().unwrap().success());
    }
    fs::write(
        dir.join("sample.sx"),
        "module sample\nfn f(let s:Slice[u8],let i:usize)->u8{s[i]}",
    )
    .unwrap();
    assert!(run(&["build", "sample.sx", "--emit=ir"]).status.success());
    let ir = fs::read_to_string(dir.join("sample.sx.ir")).unwrap();
    assert!(
        ir.contains("elidable: false") && ir.contains("reason: Bounds"),
        "{ir}"
    );
    fs::write(dir.join("sample.sx"),"module sample\ntype N=i32 where self>0; fn f(let x:i32)->N{if x>0i32{return x+1i32;} 1i32}").unwrap();
    for cmd in ["check", "test", "build"] {
        let out = run(&[cmd, "sample.sx", "--diag=json"]);
        let msg = String::from_utf8(out.stdout).unwrap();
        assert!(
            !out.status.success()
                && msg.contains("E0702_REFINEMENT_UNPROVEN")
                && msg.contains("counterexample")
                && msg.contains("2147483647"),
            "{msg}"
        );
    }
    fs::remove_dir_all(dir).unwrap();
}
