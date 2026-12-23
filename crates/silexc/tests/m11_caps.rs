use std::{fs, process::Command};

#[test]
fn canonical_policy_metadata_and_erased_derivation() {
    let dir = std::env::temp_dir().join(format!("silex-m11-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fs::write(
        dir.join("silex.toml"),
        r#"[policy]
capabilities=["Net", "Fs[ReadOnly, Root(\"/data\")]"]
"#,
    )
    .unwrap();
    fs::write(
        dir.join("sample.sx"),
        r#"module sample
fn derive(let r:RootCap){let n=cap_net(r);let a:cap Net[AllowHost("a:443")]=attenuate(n);}
export "C" fn use_caps(let n:cap Net[AllowHost("a:443")],let f:cap Fs[ReadOnly,Root("/data/sub")]){}
"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&dir)
        .args(["build", "sample.sx", "--dev", "--emit=obj,header,caps"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let caps = fs::read_to_string(dir.join("sample.caps.json")).unwrap();
    assert!(
        caps.contains(
            r#""use_caps": ["Fs[ReadOnly, Root(\"/data/sub\")]", "Net[AllowHost(\"a:443\")]"]"#
        ),
        "{caps}"
    );
    assert!(caps.contains(r#"{"kind": "Net", "host": "a:443"}"#));
    assert!(caps.contains(r#"{"kind": "Fs", "mode": "ReadOnly", "root": "/data/sub"}"#));
    let release = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&dir)
        .args(["build", "sample.sx", "--release", "--emit=obj,llvm-ir"])
        .output()
        .unwrap();
    assert!(release.status.success(), "{release:?}");
    fs::remove_dir_all(dir).unwrap();
}
