#![forbid(unsafe_code)]
use std::{fs, path::PathBuf, process::Command};
struct Case(PathBuf);
impl Drop for Case {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Case {
    fn new() -> Self {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .canonicalize()
            .unwrap()
            .join(format!(
                "m50-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_silexc"));
        c.current_dir(&self.0).env("SILEX_CACHE_DIR", "");
        c
    }
    fn check(&self, src: &str, err: Option<&str>) {
        fs::write(self.0.join("m.sx"), format!("module m\n{src}")).unwrap();
        let o = self
            .cmd()
            .args(["check", "--no-cache", "m.sx", "--diag=json"])
            .output()
            .unwrap();
        assert_eq!(o.status.success(), err.is_none(), "{o:?}");
        if let Some(e) = err {
            assert!(format!("{o:?}").contains(e), "{o:?}");
        }
    }
}
#[test]
fn associated_bounds() {
    let c = Case::new();
    c.check("trait B[T]{} trait D{} trait A[T]{type X:B[T]+D;} struct Holder[H:B[u8]]{v:H} fn f[C:A[u8]](let x:C::X)->Holder[C::X]{Holder[C::X]{v:x}}",None);
    let src = r#"trait Hashable { fn hash(let self) -> u64; }
trait Container { type Item: Hashable; fn get(let self) -> Self::Item; }
struct Value{}
impl Hashable for Value {fn hash(let self)->u64{42u64}}
struct Box{}
impl Container for Box {type Item=Value;fn get(let self)->Value{Value{}}}
fn hash_it[H:Hashable](let v:H)->u64{v.hash()}
fn digest[C:Container](let x:C::Item)->u64{hash_it[C::Item](x)}
test "digest"{if digest[Box](Box{}.get())!=42u64{trap();}}"#;
    c.check(src, None);
    for args in [
        vec!["fmt", "m.sx"],
        vec!["fmt", "--check", "m.sx"],
        vec!["test", "m.sx"],
    ] {
        let o = c.cmd().args(args).output().unwrap();
        assert!(o.status.success(), "{o:?}");
    }
    assert!(
        fs::read_to_string(c.0.join("m.sx"))
            .unwrap()
            .contains("type Item: Hashable;")
    );
    c.check(
        "trait A{type X:A;} struct S{} impl A for S{type X=S;}",
        None,
    );
    c.check(
        "trait B{} trait A{type X:B;} struct S[T]{x:T} impl[T:B] A for S[T]{type X=T;}",
        None,
    );
}
#[test]
fn rejected_bounds() {
    let c = Case::new();
    for src in [
        "trait Hashable{} trait Container{type Item:Hashable;} struct Bad{} struct Unhashable{} impl Container for Bad{type Item=Unhashable;}",
        "trait A{type X:Missing;}",
        "trait B{type Y;} trait A{type X:B;} fn need[V:B[Y=u64]](){} fn f[T:A](){need[T::X]();}",
        "trait B{} trait A{type X:B;} struct S[T]{x:T} impl[T] A for S[T]{type X=T;}",
    ] {
        c.check(src, Some("E0228"));
    }
    for src in [
        "trait B{} trait A{type X:B;} struct S[T,U]{x:T,y:U} impl[T:A[X=U],U] A for S[T,U]{type X=T::X;}",
        "trait B{} trait A{type X:B;} struct S[T:B]{x:T} fn f[T:A[X=U],U](let v:S[T::X]){}",
    ] {
        c.check(src, Some("E0228"));
        c.check(&src.replace("X=U],U]", "X=U],U:B]"), None);
    }
    c.check("trait A{type X:B[Missing];} trait B[T]{}", Some("E0208"));
    let eq = "trait B{} trait A{type X:B;} fn need[V:B](){} fn f[T:A[X=U],U](){need[T::X]();}";
    c.check(eq, Some("E0228"));
    c.check(&eq.replace(",U]", ",U:B]"), None);
    c.check("trait B{} trait A{type X:B;} struct S[T]{x:T} impl[T:B] A for S[T]{type X=T;} impl A for S[u8]{type X=u8;}",Some("E0227"));
    c.check("trait A{type X:A;} struct S[T]{v:T} impl[T] A for S[T]{type X=S[Option[T]];} fn grow[T:A](){grow[T::X]();} fn start(){grow[S[u8]]();}",Some("E0805"));
    for bound in ["B[Y=u64]", "T::X", "B[1]", "B[T::X]"] {
        c.check(
            &format!("trait B{{type Y;}} trait A{{type X:{bound};}}"),
            Some("E0233"),
        );
    }
}
#[cfg(unix)]
#[test]
fn tool_hash() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let c = Case::new();
    fs::write(c.0.join("m.sx"), "module m export \"C\" fn f()->u32{1u32}").unwrap();
    let clang = c.0.join("clang");
    let wrapper = |n: usize, ch: char| {
        fs::write(&clang,format!(r#"#!/bin/sh
case " $* " in *" --version "*) PATH="$ORIGINAL_PATH" clang "$@" || exit 1; echo "version $VERSION"; exit 0;; esac
case " $* " in *' -c '*) if test -f mutate; then echo '#' >> "$0"; fi;; esac
PATH="$ORIGINAL_PATH" exec clang "$@"
#{}"#,ch.to_string().repeat(n))).unwrap();
        fs::set_permissions(&clang, fs::Permissions::from_mode(0o700)).unwrap();
    };
    let run = |state: &str, version: &str| {
        let mut cmd = c.cmd();
        for (k, _) in std::env::vars_os() {
            if k.as_encoded_bytes().starts_with(b"LD_")
                || k.as_encoded_bytes().starts_with(b"DYLD_")
            {
                cmd.env_remove(k);
            }
        }
        let path = std::env::var_os("PATH").unwrap();
        let o = cmd
            .env("ORIGINAL_PATH", &path)
            .env("VERSION", version)
            .env(
                "PATH",
                std::env::join_paths(
                    std::iter::once(c.0.clone()).chain(std::env::split_paths(&path)),
                )
                .unwrap(),
            )
            .args([
                "build",
                "m.sx",
                "--out",
                "out",
                "--release",
                "--emit=obj,lib",
                "--stats",
                if state == "bypassed" {
                    "--no-cache"
                } else {
                    "--cache-dir=cache"
                },
            ])
            .output()
            .unwrap();
        assert!(
            o.status.success()
                && String::from_utf8_lossy(&o.stderr).trim() == format!("cache: {state}"),
            "{o:?}"
        );
        ["out/m.o", "out/libm.a"].map(|p| fs::read(c.0.join(p)).unwrap())
    };
    let record = || {
        fs::read_dir(c.0.join("cache"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().is_some_and(|s| s == "sha256"))
    };
    wrapper(0, 'a');
    let expected = run("bypassed", "1");
    assert_eq!(run("miss", "1"), expected);
    assert!(record().is_none());
    wrapper(1_048_576, 'a');
    assert_eq!(run("miss", "1"), expected);
    assert!(record().is_none());
    std::thread::sleep(std::time::Duration::from_secs(2));
    assert_eq!(run("hit", "1"), expected);
    let file = record().unwrap();
    let inode = fs::metadata(&file).unwrap().ino();
    assert_eq!(run("hit", "1"), expected);
    assert_eq!(inode, fs::metadata(&file).unwrap().ino());
    let original = fs::read(&file).unwrap();
    fs::write(&file, "bad").unwrap();
    assert_eq!(run("hit", "1"), expected);
    assert_eq!(fs::read(&file).unwrap(), original);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(run("hit", "1"), expected);
    assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
    // A mode change updates ctime without changing size, contents or mtime.
    fs::set_permissions(&clang, fs::Permissions::from_mode(0o755)).unwrap();
    std::thread::sleep(std::time::Duration::from_secs(2));
    assert_eq!(run("hit", "1"), expected);
    assert_ne!(fs::read(&file).unwrap(), original);
    assert_eq!(run("miss", "2"), expected);
    wrapper(1_048_576, 'b');
    assert_eq!(run("miss", "2"), expected);
    wrapper(1_048_577, 'b');
    assert_eq!(run("miss", "2"), expected);
    fs::write(c.0.join("mutate"), "").unwrap();
    run("miss", "3");
    fs::remove_file(c.0.join("mutate")).unwrap();
    wrapper(1_048_577, 'b');
    run("miss", "3");
}

#[test]
fn defining_module() {
    for (import, valid) in [
        ("import a {A,B};", true),
        ("import a {A}; trait B{}", false),
    ] {
        let mut d = silex_diag::DiagBag::new();
        let client =
            format!("module b {import} struct C{{}} impl B for C{{}} impl A for C{{type X=C;}}");
        let sources = ["module a pub trait B{} pub trait A{type X:B;}", &client];
        let modules: Vec<_> = sources
            .iter()
            .enumerate()
            .map(|(index, s)| {
                let m = silex_parser::parse_module(
                    silex_diag::FileId(index.try_into().unwrap()),
                    s,
                    &mut d,
                )
                .unwrap();
                (format!("{}.sx", m.path[0].name), m)
            })
            .collect();
        let program = silex_typeck::check_package_with_policy(
            &modules,
            silex_typeck::BuildPolicy::default(),
            false,
            &mut d,
        );
        assert_eq!(
            program.is_some() && !d.has_errors(),
            valid,
            "{:?}",
            d.items()
        );
        if !valid {
            assert!(
                d.items()
                    .iter()
                    .any(|e| e.code == silex_diag::ErrorCode::E0228_TRAIT_CONTRACT_MISMATCH)
            );
        }
    }
}

#[test]
fn array_len_and_const_shadowing_rejected() {
    // M1: Non-literal array length in declaration bound must fail closed with E0233.
    let mut d = silex_diag::DiagBag::new();
    let m1 = silex_parser::parse_module(
        silex_diag::FileId(0),
        "module m const N:usize=4; trait B[T]{} trait A[const N:usize]{type X:B[[u8;N]];} struct V{} impl B[[u8;N]] for V{} struct S{} impl A[8] for S{type X=V;}",
        &mut d,
    )
    .unwrap();
    let _ = silex_typeck::check_module(&m1, &mut d);
    assert!(
        d.items()
            .iter()
            .any(|e| e.code == silex_diag::ErrorCode::E0233_UNSUPPORTED_ASSOC_PROJECTION),
        "expected E0233, got {:?}",
        d.items()
    );

    // M2: Module const with same name as trait type parameter must not capture type parameter.
    let mut d = silex_diag::DiagBag::new();
    let sources = [
        "module a pub const T:usize=1; pub trait B[U]{} pub trait A[T]{type X:B[T];}",
        "module b import a {T,A,B}; struct V[U]{} impl[T] B[T] for V[T]{} struct S{} impl A[u8] for S{type X=V[u16];}",
    ];
    let modules: Vec<_> = sources
        .iter()
        .enumerate()
        .map(|(index, s)| {
            let m = silex_parser::parse_module(
                silex_diag::FileId(index.try_into().unwrap()),
                s,
                &mut d,
            )
            .unwrap();
            (format!("{}.sx", m.path[0].name), m)
        })
        .collect();
    let _ = silex_typeck::check_package_with_policy(
        &modules,
        silex_typeck::BuildPolicy::default(),
        false,
        &mut d,
    );
    assert!(
        d.items()
            .iter()
            .any(|e| e.code == silex_diag::ErrorCode::E0228_TRAIT_CONTRACT_MISMATCH),
        "expected E0228, got {:?}",
        d.items()
    );
}
