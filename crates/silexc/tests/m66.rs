#![forbid(unsafe_code)]
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};
#[path = "../src/sha256.rs"]
pub mod sha256;
use sha256::digest;
const BIN: &str = env!("CARGO_BIN_EXE_silexc");
const TOKEN: &str = "0123456789abcdef0123456789abcdef";
const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const DATA: &[u8] = b"confined content\n";
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn run(c: &mut Command) -> String {
    let o = c.output().unwrap();
    let out = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(o.status.success(), "{c:?} {:?} {out}", o.status);
    out
}
fn cli(dir: &Path) -> Command {
    let mut c = Command::new(BIN);
    c.current_dir(dir).env("SILEX_CACHE_DIR", "");
    c
}
fn example() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/silex-shell")
        .canonicalize()
        .unwrap()
}
struct Stage(PathBuf);
impl Drop for Stage {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
impl Stage {
    fn new(label: &str) -> Self {
        let root = example()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("target")
            .canonicalize()
            .unwrap();
        for p in root.ancestors() {
            assert_eq!(
                fs::metadata(p).unwrap().permissions().mode() & 2,
                0,
                "untrusted ancestor {}",
                p.display()
            );
        }
        let path = root.join(format!("m66-{label}-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        for sub in [
            "workspace",
            "keys",
            "worker",
            "proxy/vendor/approval",
            "proxy/vendor/signer",
            "proxy/vendor/ed25519",
        ] {
            fs::create_dir_all(path.join(sub)).unwrap();
        }
        fs::write(path.join("workspace/input.txt"), DATA).unwrap();
        fs::write(path.join("keys/seed"), unhex(SEED)).unwrap();
        fs::write(path.join("keys/auth"), TOKEN).unwrap();
        Self(path)
    }
}
fn stage(dir: &Path, src: &str, files: &[&str], vars: &[(&str, &str)]) {
    for f in files {
        let mut data = fs::read_to_string(example().join(src).join(f)).unwrap();
        for (from, to) in vars {
            data = data.replace(from, to);
        }
        fs::write(dir.join(f), data).unwrap();
    }
}
fn build(dir: &Path, name: &str) -> PathBuf {
    run(cli(dir).args(["lock", "."]));
    let mut c = cli(dir);
    c.args([
        "build",
        ".",
        "--locked",
        "--emit=exe,ir",
        "--out",
        "out",
        "--name",
        name,
    ]);
    if !cfg!(debug_assertions) {
        c.arg("--release");
    }
    run(&mut c);
    let exe = dir.join("out").join(name);
    assert!(exe.is_file(), "expected executable at {}", exe.display());
    exe
}
fn pin(s: &str) -> String {
    format!(
        "[{}]",
        unhex(s)
            .iter()
            .map(|v| format!("{v}u8"))
            .collect::<Vec<_>>()
            .join(",")
    )
}
fn verify(dir: &Path, exe: &Path, sandbox: Option<&[u8]>) -> (String, String) {
    let image = fs::read(exe).unwrap();
    let start = image
        .windows(13)
        .position(|w| w == b"SILEX-POLICY\x01")
        .unwrap();
    let mut pos = start + 13;
    let word =
        |i| usize::try_from(u32::from_le_bytes(image[i..i + 4].try_into().unwrap())).unwrap();
    let count = word(pos);
    pos += 4;
    assert_eq!(count, if sandbox.is_some() { 4 } else { 5 });
    for _ in 0..count * 3 {
        pos += 4 + word(pos);
    }
    let policy = digest(image[start..pos].to_vec());
    let hash = digest(image);
    let report = run(cli(dir).arg("verify").arg(exe).args([
        "--manifest",
        "silex.toml",
        "--expected-sha256",
        &hash,
        "--json",
    ]));
    let units = if sandbox.is_some() {
        r#"["fs","sandbox","stdio","thread"]"#
    } else {
        r#"["fs","net","proc","reactor","thread"]"#
    };
    let desc = sandbox.map_or_else(
        || "null".to_owned(),
        |s| format!("\"{}\"", digest(s.to_vec())),
    );
    for expected in [
        r#""verified":true"#.to_string(),
        r#""assurance":"digest_pinned_structural""#.to_string(),
        format!(r#""authorized_units":{units}"#),
        format!(r#""linked_units":{units}"#),
        format!(r#""policy_sha256":"{policy}""#),
        format!(r#""sandbox_policy_sha256":{desc}"#),
    ] {
        assert!(report.contains(&expected), "{expected} {report}");
    }
    (hash, policy)
}
fn clang(dir: &Path, name: &str, source: &str) -> PathBuf {
    let file = dir.join(format!("{name}.c"));
    fs::write(&file, source).unwrap();
    let exe = dir.join(name);
    run(silex_codegen_mlir::clang_driver(None)
        .unwrap()
        .args([
            "-O2",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            if cfg!(target_os = "macos") {
                "-D_DARWIN_C_SOURCE"
            } else {
                "-D_GNU_SOURCE"
            },
        ])
        .arg(file)
        .arg("-o")
        .arg(&exe));
    exe
}
fn kernel(dir: &Path, exe: &Path, package: &Path) -> (String, String) {
    let workspace = dir.join("workspace");
    let root = workspace.as_os_str().as_encoded_bytes();
    let mut expected = vec![1, 3, 1, 0, 1];
    expected.extend(u16::try_from(root.len()).unwrap().to_le_bytes());
    expected.extend(root);
    let image = fs::read(exe).unwrap();
    let descriptor = image
        .windows(expected.len())
        .find(|w| *w == expected)
        .unwrap();
    // The offline verifier checks the named read-only descriptor against the manifest.
    let pins = verify(package, exe, Some(descriptor));
    let values = descriptor
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let probe = clang(
        dir,
        "probe",
        &format!(
            r#"#define SILEX_STDIO 1
{}
#include <sys/socket.h>
#ifdef __APPLE__
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#include <netinet/in.h>
#endif
int main(void) {{
 uint8_t policy[] = {{{values}}};
 int before=open("keys/seed",O_RDONLY);
 if(before<0 || close(before))return 1;
#ifdef __APPLE__
 int control=socket(PF_SYSTEM,SOCK_DGRAM,SYSPROTO_CONTROL);
 if(control<0 || close(control))return 8;
#endif
 if(__silex_sandbox_init(policy,sizeof policy))return 2;
#ifdef __linux__
 int fd=checked_open(AT_FDCWD,"workspace/input.txt",O_RDONLY);
#else
 int fd=open("workspace/input.txt",O_RDONLY);
#endif
 char c;
 if(fd<0 || read(fd,&c,1)!=1 || c!='c' || close(fd))return 3;
#ifdef __linux__
 fd=checked_open(AT_FDCWD,"keys/seed",O_RDONLY);
#else
 fd=open("keys/seed",O_RDONLY);
#endif
 if(fd>=0 || (errno!=EACCES && errno!=EPERM))return 4;
#ifdef __linux__
 fd=checked_open(AT_FDCWD,"keys/seed",O_WRONLY);
#else
 fd=open("keys/seed",O_WRONLY);
#endif
 if(fd>=0 || (errno!=EACCES && errno!=EPERM))return 5;
#ifdef __APPLE__
 if(socket(PF_SYSTEM,SOCK_DGRAM,SYSPROTO_CONTROL)>=0 || (errno!=EACCES && errno!=EPERM))return 9;
 // Seatbelt can allow an unconnected TCP descriptor. It must deny connect.
 fd=socket(AF_INET,SOCK_STREAM,0);
 if(fd>=0) {{
   struct sockaddr_in addr={{.sin_family=AF_INET,.sin_port=htons(1),.sin_addr.s_addr=htonl(INADDR_LOOPBACK)}};
   if(connect(fd,(struct sockaddr *)&addr,sizeof addr)>=0)return 10;
 }}
#else
 if(socket(AF_INET,SOCK_STREAM,0)>=0)return 6;
#endif
 if(errno!=EACCES && errno!=EPERM)return 6;
 char *args[]={{"false",NULL}}, *env[]={{NULL}};
 if(execve("/usr/bin/false",args,env)!=-1 || (errno!=EACCES && errno!=EPERM))return 7;
 return 0;
}}"#,
            silex_codegen_mlir::SANDBOX_RUNTIME
        ),
    );
    run(Command::new(probe)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped()));
    pins
}
fn openssl() -> String {
    for path in [
        "/opt/homebrew/bin/openssl",
        "/usr/local/bin/openssl",
        "openssl",
    ] {
        if let Ok(o) = Command::new(path).arg("version").output() {
            let v = String::from_utf8_lossy(&o.stdout);
            if o.status.success()
                && !v.contains("LibreSSL")
                && v.starts_with("OpenSSL ")
                && v.split_whitespace()
                    .nth(1)
                    .unwrap()
                    .split('.')
                    .next()
                    .unwrap()
                    .parse::<u32>()
                    .is_ok_and(|m| m >= 3)
            {
                return path.to_owned();
            }
        }
    }
    panic!("OpenSSL >= 3 required, LibreSSL is unsupported")
}
struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        self.0.wait().unwrap();
    }
}
fn request(server: &mut Server, port: u16, path: &str, auth: &str, status: u16) -> Vec<u8> {
    let mut stream = (0..200)
        .find_map(|_| {
            assert_eq!(server.0.try_wait().unwrap(), None);
            TcpStream::connect(("127.0.0.1", port)).ok().or_else(|| {
                std::thread::sleep(Duration::from_millis(10));
                None
            })
        })
        .expect("listener startup");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    // Send malformed requests in one buffer. Otherwise the proxy can
    // reject a partial path and close while the client still sends headers.
    let request = format!("GET /{path} HTTP/1.1\r\nHost: localhost\r\n{auth}\r\n");
    stream.write_all(request.as_bytes()).unwrap();
    let mut out = Vec::new();
    stream
        .read_to_end(&mut out)
        .unwrap_or_else(|err| panic!("{path:?} expected {status}: {err}, received {out:?}"));
    let split = out
        .windows(4)
        .position(|v| v == b"\r\n\r\n")
        .unwrap_or_else(|| {
            panic!(
                "no HTTP response for {path:?}: {:?} {:?}",
                server.0.try_wait(),
                out
            )
        });
    let headers = std::str::from_utf8(&out[..split]).unwrap();
    assert!(
        headers.starts_with(&format!("HTTP/1.1 {status} ")),
        "{path:?} {headers}"
    );
    let body = out[split + 4..].to_vec();
    assert!(headers.contains(&format!("Content-Length: {}", body.len())));
    body
}
fn check_receipt(dir: &Path, data: &[u8], nonce: u8, policy: &str, worker: &str) {
    let (body, sig) = data.split_at(data.len() - 64);
    // Compare each item with its one permitted deterministic CBOR encoding.
    let mut rest = body;
    let mut item = |b: &[u8]| {
        rest = rest
            .strip_prefix(b)
            .unwrap_or_else(|| panic!("expected {b:?}, got {rest:?}"));
    };
    item(&[0x89, 1, nonce]);
    item(&[0x58, 32]);
    item(&unhex(&digest(b"input.txt".to_vec())));
    item(b"\x69input.txt");
    for hash in [policy, worker] {
        item(&[0x58, 32]);
        item(&unhex(hash));
    }
    item(&[0, 0, 0x58, 32]);
    let mut result = vec![0x58, 32];
    result.extend(unhex(&digest(DATA.to_vec())));
    item(&unhex(&digest(result)));
    assert!(rest.is_empty());
    let mut key = unhex("302a300506032b6570032100");
    key.extend(unhex(PUBLIC));
    fs::write(dir.join("pub.der"), key).unwrap();
    fs::write(
        dir.join("signed"),
        [b"silex-shell-receipt-v1\0".as_slice(), body].concat(),
    )
    .unwrap();
    fs::write(dir.join("signature"), sig).unwrap();
    run(Command::new(openssl()).current_dir(dir).args([
        "pkeyutl",
        "-verify",
        "-rawin",
        "-pubin",
        "-keyform",
        "DER",
        "-inkey",
        "pub.der",
        "-in",
        "signed",
        "-sigfile",
        "signature",
    ]));
}
#[test]
fn vectors() {
    let mut c = cli(&example());
    c.args(["test", "ed25519"]);
    if !cfg!(debug_assertions) {
        c.arg("--release");
    }
    assert!(run(&mut c).contains("3 passed"));
}
#[test]
fn standalone() {
    let stage_dir = Stage::new("shell");
    let dir = &stage_dir.0;
    let workspace = dir.join("workspace");
    let keys = dir.join("keys");
    let w = dir.join("worker");
    stage(
        &w,
        "worker",
        &["main.sx", "silex.toml"],
        &[("/WORKSPACE", workspace.to_str().unwrap())],
    );
    let worker = build(&w, "silex-shell-worker");
    let (hash, policy) = kernel(dir, &worker, &w);
    worker_checks(&worker, &workspace);
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let p = dir.join("proxy");
    stage(
        &p.join("vendor/ed25519"),
        "ed25519",
        &["ed25519.sx", "silex.toml"],
        &[],
    );
    stage(
        &p,
        "proxy",
        &[
            "main.sx",
            "silex.toml",
            "vendor/approval/lib.sx",
            "vendor/approval/silex.toml",
            "vendor/signer/lib.sx",
            "vendor/signer/silex.toml",
        ],
        &[
            ("/WORKER", worker.to_str().unwrap()),
            ("/SECRETS", keys.to_str().unwrap()),
            ("18080", &port.to_string()),
            (
                "POLICY: [u8; 32] = [0u8; 32];",
                &format!("POLICY: [u8; 32] = {};", pin(&policy)),
            ),
            (
                "BINARY: [u8; 32] = [0u8; 32];",
                &format!("BINARY: [u8; 32] = {};", pin(&hash)),
            ),
        ],
    );
    let proxy = build(&p, "silex-shell-proxy");
    verify(&p, &proxy, None);
    let mut server = Server(Command::new(&proxy).spawn().unwrap());
    let auth = format!("X-Silex-Auth: {TOKEN}\r\n");
    request(&mut server, port, "input.txt", "", 401);
    request(&mut server, port, "../keys/seed", &auth, 403);
    let result = request(&mut server, port, "input.txt", &auth, 200);
    check_receipt(dir, &result, 3, &policy, &hash);
    drop(server);
    audit(&p);
    soundness(&p, &worker, &keys, port);
    // A successful execution with a different digest or nonce must
    // produce no signature.
    let main = p.join("main.sx");
    let src = fs::read_to_string(&main).unwrap();
    for altered in [
        src.replace("sha256(path)", "sha256(empty[..])"),
        src.replace(
            "evaluate_policy(path, nonce)",
            "evaluate_policy(path, nonce + 1u64)",
        ),
    ] {
        assert_ne!(src, altered);
        fs::write(&main, altered).unwrap();
        let mismatch = build(&p, "mismatch");
        let mut other = Server(Command::new(mismatch).spawn().unwrap());
        assert!(request(&mut other, port, "input.txt", &auth, 403).is_empty());
        drop(other);
    }
    fs::write(main, src).unwrap();
    launch_checks(dir, &p, &worker, port, &auth);
}

fn reject(p: &Path, source: &str, code: &str) {
    fs::write(p.join("main.sx"), source).unwrap();
    let o = cli(p)
        .args(["check", ".", "--locked", "--diag=json"])
        .output()
        .unwrap();
    let diag = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stderr),
        String::from_utf8_lossy(&o.stdout)
    );
    assert!(
        !o.status.success() && diag.contains(code),
        "{code} {source} {diag}"
    );
}
fn soundness(p: &Path, worker: &Path, keys: &Path, port: u16) {
    let original = fs::read_to_string(p.join("main.sx")).unwrap();
    let proc = format!(
        r#"let c:cap Proc[Exec("{}")]=cap_proc(root);let args=b"";"#,
        worker.display()
    );
    let fs = format!(
        r#"let c:cap Fs[ReadOnly,Root("{}")]=cap_fs(root);let name=b"seed";let f=fs_open(c,name[..],FS_OPEN_READ);match sink f{{Ok(x)=>{{let _=fs_close(sink x);}},Err(_)=>{{}}}};"#,
        keys.display()
    );
    for body in [
        fs,
        format!(
            "{proc}let a=proc_spawn(c,args[..]);match sink a{{Ok(h)=>{{let _=proc_wait(sink h);}},Err(_)=>{{}}}};"
        ),
        format!(
            "{proc}let p=proc_pipe(c);let a=match sink p{{Ok(x)=>sink x,Err(_)=>trap()}};let PipePair{{reader,writer}}=sink a;let q=proc_pipe(c);let b=match sink q{{Ok(x)=>sink x,Err(_)=>trap()}};let PipePair{{reader:r,writer:w}}=sink b;let _=pipe_read_close(sink r);let a2=proc_spawn_io(c,args[..],sink reader,sink writer,sink w);match sink a2{{Ok(h)=>{{let _=proc_wait(sink h);}},Err(_)=>{{}}}};"
        ),
        "let d=cap_declassify(root);".to_owned(),
    ] {
        reject(
            p,
            &format!("module proxy fn main(sink root:RootCap){{{body}}}"),
            "E0503",
        );
    }
    reject(p, &r#"module proxy fn leak(inout s:TcpStream[Net[Listen("127.0.0.1:18080")]],let data:Slice[u8]@enclave){let _=net_tcp_write(inout s,data);}"#.replace("18080",&port.to_string()), "E0401_SPACE_MISMATCH");
    let imports = "module proxy import approval.lib {Path,ApprovalTicket,ExecutionRecord,extract}; import signer.lib {AuthProof,sign_receipt};";
    let path = "Path{bytes:[0u8;240],len:1usize}";
    for (name, fields) in [
        (
            "ApprovalTicket",
            format!("nonce:1u64,req_sha256:z,path:{path}"),
        ),
        (
            "ExecutionRecord",
            format!(
                "nonce:1u64,req_sha256:z,approved_path:{path},worker_policy_sha256:z,worker_sha256:z,exit_kind:0u8,exit_code:0i32,result_sha256:z"
            ),
        ),
        ("AuthProof", "nonce:1u64,req_sha256:z".to_owned()),
    ] {
        reject(
            p,
            &format!("{imports} fn forge()->{name}{{let z=[0u8;32];{name}{{{fields}}}}}"),
            "E0308",
        );
        reject(p, &format!("{imports} fn lose(sink x:{name}){{}}"), "E0301");
    }
    reject(
        p,
        &format!(
            "{imports} fn wrong(let r:RootCap,sink a:AuthProof,sink t:ApprovalTicket){{let _=sign_receipt(r,sink a,sink t);}}"
        ),
        "E0202",
    );
    reject(
        p,
        &format!(
            "{imports} fn twice(sink x:ExecutionRecord){{let _=extract(sink x);let _=extract(sink x);}}"
        ),
        "E0302",
    );
    reject(
        p,
        "module proxy fn leak(let seed:[u8;32]@enclave)->[u8;32]{seed}",
        "E0412",
    );
    fs::write(p.join("main.sx"), original).unwrap();
}

fn function_names(src: &str) -> Vec<&str> {
    src.lines()
        .filter_map(|l| {
            l.trim_start_matches("pub ")
                .strip_prefix("fn ")?
                .split_once('(')
                .map(|x| x.0)
        })
        .collect()
}

fn audit(p: &Path) {
    let ir = fs::read_to_string(p.join("out/ed25519.ed25519.sx.ir")).unwrap();
    let src = fs::read_to_string(p.join("vendor/ed25519/ed25519.sx")).unwrap();
    let names = function_names(&src);
    let functions: Vec<_> = ir.split("InternalFast fn sx.").skip(1).collect();
    assert_eq!(functions.len(), names.len());
    audit_ir(
        &names,
        &functions,
        &["sign"],
        &["scale", "sha512", "mul", "reduce", "scalar_sum", "sign"],
    );
    assert!(ir.contains("CtSelect(") && ir.contains("VolatileZeroize"));
    let signer = fs::read_to_string(p.join("out/signer.lib.sx.ir")).unwrap();
    let functions: Vec<_> = signer.split("InternalFast fn sx.").skip(1).collect();
    let src = fs::read_to_string(p.join("vendor/signer/lib.sx")).unwrap();
    let local = function_names(&src);
    assert!(signer.contains("VolatileZeroize"));
    audit_ir(
        &local,
        &functions,
        &["verify_auth", "sign_receipt", "discard"],
        &["load", "encode"],
    );
    if !cfg!(debug_assertions) {
        disassembly(p, &names);
    }
}

fn audit_ir(names: &[&str], functions: &[&str], roots: &[&str], required: &[&str]) {
    let mut work: Vec<_> = roots
        .iter()
        .map(|n| names.iter().position(|name| name == n).unwrap())
        .collect();
    let mut seen = std::collections::BTreeSet::new();
    while let Some(i) = work.pop() {
        if !seen.insert(i) {
            continue;
        }
        let f = functions[i];
        assert!(f.starts_with(&format!("{i}(")));
        let mut constants = std::collections::BTreeSet::new();
        let mut public_checks = std::collections::BTreeSet::new();
        let mut wipes = Vec::new();
        for line in f.lines().map(str::trim) {
            if let Some((_, call)) = line.split_once("Call(") {
                let callee = call.split_once(',').unwrap().0.parse().unwrap();
                // Imported functions follow the local definitions in module IR.
                if callee < names.len() {
                    work.push(callee);
                }
            }
            if let Some((reg, op)) = line.split_once(" =  ") {
                if op.starts_with("Const(") {
                    constants.insert(reg);
                }
                // Bounds and shift guards can carry an enclave type for the
                // constant width. The variable operand must be public.
                if let Some(args) = op.strip_prefix("Compare(\"uge\", ") {
                    let (a, b) = args.trim_end_matches(')').split_once(", ").unwrap();
                    if a.ends_with("@host") && constants.contains(b) {
                        public_checks.insert(reg);
                    }
                }
            }
            if let Some(branch) = line.strip_prefix("Some(Branch(") {
                let cond = branch.split_once(',').unwrap().0;
                assert!(
                    cond.ends_with("@host") || public_checks.contains(cond),
                    "{} {line}",
                    names[i]
                );
            }
            if let Some(check) = line.strip_prefix("BoundsCheck { index: ") {
                let (index, rest) = check.split_once(", len: ").unwrap();
                let len = rest.split_once(',').unwrap().0;
                for operand in [index, len] {
                    assert!(
                        operand.ends_with("@host") || constants.contains(operand),
                        "{line}"
                    );
                }
            }
            if line.contains("div\"") || line.contains("rem\"") {
                assert!(!line.contains("@enclave"), "{line}");
            }
            if let Some((slot, layout)) = line.split_once(" = alloca ")
                && layout.ends_with("@enclave")
            {
                let size = layout.split_whitespace().next().unwrap();
                wipes.push(format!(
                    "VolatileZeroize {{ ptr: {slot}:i64@enclave, len: {size} }}"
                ));
            }
        }
        if matches!(names[i], "verify_auth" | "sign_receipt") {
            assert!(
                wipes.iter().any(|wipe| wipe.ends_with("len: 32 }")),
                "{} missing enclave key slot",
                names[i]
            );
        }
        for block in f
            .split("\nbb")
            .filter(|b| b.contains("Some(Return") || b.contains("Some(Trap"))
        {
            for wipe in &wipes {
                assert!(block.contains(wipe), "{} missing {wipe}", names[i]);
            }
        }
    }
    for &name in required {
        assert!(seen.iter().any(|i| names[*i] == name));
    }
}

// Use a separately locked deployment to observe process starts. A successful
// control request proves that the marker would detect a launch.
fn launch_checks(dir: &Path, p: &Path, worker: &Path, port: u16, auth: &str) {
    let marker = dir.join("started");
    let probe = clang(
        dir,
        "observer",
        &format!(
            r#"#include <stdio.h>
#include <unistd.h>
#include <time.h>
int main(void){{
 FILE *f=fopen("{}","w");
 if(!f)return 1;
 fprintf(f,"%d",(int)getpid());
 fclose(f);
 unsigned char b[256];
 if(read(0,b,sizeof b)<1)return 2;
 for(int i=0;i<38;i++){{
  if(write(1,"x",1)!=1)return 3;
  struct timespec delay={{0,50000000}}; nanosleep(&delay,NULL);
 }}
 sleep(10);
 return 0;
}}"#,
            marker.display()
        ),
    );
    let next = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    for file in [
        "main.sx",
        "silex.toml",
        "vendor/approval/lib.sx",
        "vendor/approval/silex.toml",
    ] {
        let path = p.join(file);
        let text = fs::read_to_string(&path)
            .unwrap()
            .replace(worker.to_str().unwrap(), probe.to_str().unwrap())
            .replace(&format!("127.0.0.1:{port}"), &format!("127.0.0.1:{next}"))
            .replace(&format!("{port}u16"), &format!("{next}u16"))
            .replace(
                &pin(&digest(fs::read(worker).unwrap())),
                &pin(&digest(fs::read(&probe).unwrap())),
            );
        fs::write(path, text).unwrap();
    }
    let approval = p.join("vendor/approval/lib.sx");
    let configured = fs::read_to_string(&approval).unwrap();
    for name in ["BINARY", "POLICY"] {
        let line = configured
            .lines()
            .find(|line| line.starts_with(&format!("const {name}:")))
            .unwrap();
        fs::write(
            &approval,
            configured.replace(line, &format!("const {name}: [u8; 32] = [0u8; 32];")),
        )
        .unwrap();
        let exe = build(p, "unconfigured");
        let mut server = Server(Command::new(exe).spawn().unwrap());
        assert!(request(&mut server, next, "input.txt", auth, 403).is_empty());
        assert!(!marker.exists(), "launched with zero {name}");
    }
    fs::write(approval, configured).unwrap();
    let exe = build(p, "observer-proxy");
    let mut server = Server(Command::new(exe).spawn().unwrap());
    for token in [
        "",
        "X-Silex-Auth: 00000000000000000000000000000000\r\n",
        &format!("{auth}{auth}"),
    ] {
        request(&mut server, next, "input.txt", token, 401);
    }
    for path in [
        "",
        "/input.txt",
        "../keys/seed",
        "a\\b",
        "a\0b",
        "%2E",
        "%2f",
        "%5C",
        "%00",
        "a//b",
        "a/./b",
        &"a".repeat(241),
    ] {
        request(&mut server, next, path, auth, 403);
    }
    assert!(!marker.exists());
    let start = std::time::Instant::now();
    request(&mut server, next, "input.txt", auth, 403);
    assert!(start.elapsed() < Duration::from_secs(3));
    let pid = fs::read_to_string(marker).unwrap();
    assert!(
        !Command::new("kill")
            .args(["-0", &pid])
            .output()
            .unwrap()
            .status
            .success(),
        "unreaped child {pid}"
    );
}
#[test]
fn service_checks() {
    let stage = Stage::new("service");
    let dir = &stage.0;
    let p = dir.join("service");
    fs::create_dir_all(p.join("vendor/lib")).unwrap();
    let manifest = "[dependencies]\nlib={path=\"vendor/lib\",capabilities=[\"Declassify\"]}";
    fs::write(p.join("silex.toml"), manifest).unwrap();
    fs::write(
        p.join("vendor/lib/silex.toml"),
        "[policy]\ncapabilities=[\"Declassify\"]",
    )
    .unwrap();
    fs::write(
        p.join("vendor/lib/lib.sx"),
        r"module lib.service
 pub fn call(let root:RootCap){let d=cap_declassify(root);}
 pub fn mutable(let root:RootCap,inout x:u8){call(root);x=0u8;}
 pub struct Secret{value:u8@enclave}
 pub fn unwrap(let root:RootCap,let s:Secret@enclave)->u8{let d=cap_declassify(root);declassify(s.value,d)}

 ",
    )
    .unwrap();
    let head = "module app import lib.service {call,mutable};";
    let nested = "module app import lib.service {Secret,unwrap}; fn f(let r:RootCap,let s:Secret@enclave)->u8{unwrap(r,s)}";
    let good = format!("{head} fn f(let r:RootCap){{call(r);}}");
    fs::write(p.join("main.sx"), &good).unwrap();
    run(cli(&p).args(["lock", "."]));
    run(cli(&p).args(["check", ".", "--locked"]));
    reject(&p, nested, "E0503_MANIFEST_CAP_DENIED");
    reject(
        &p,
        &format!("{head} fn f(let r:RootCap){{var x=0u8;mutable(r,inout x);}}"),
        "E0503",
    );
    reject(
        &p,
        "module app fn nested(let root:RootCap)->Option[cap Declassify]{let d=cap_declassify(root);Option::Some(d)}",
        "E0201",
    );
    reject(
        &p,
        &format!(
            "{head} fn proxy(let r:RootCap){{call(r);}} trait T{{fn f(let self,let r:RootCap);}} struct X{{}} impl T for X{{fn f(let self,let r:RootCap){{proxy(r);}}}}"
        ),
        "E0502",
    );
    fs::write(p.join("silex.toml"), "[dependencies]\nlib=\"vendor/lib\"").unwrap();
    reject(&p, &good, "E0503");

    // A valid service signature can carry a handle inside a linear result.
    // The caller must have an independent grant even if it only closes it.
    let grant = r#"capabilities=["Fs[ReadOnly, Root(\"/fixtures\")]"]"#;
    let edge = format!("[dependencies]\nlib={{path=\"vendor/lib\",{grant}}}");
    let policy = format!("[policy]\n{grant}\n");
    fs::write(p.join("vendor/lib/silex.toml"), &policy).unwrap();
    fs::write(
        p.join("vendor/lib/lib.sx"),
        r#"module lib.service
 pub fn acquire(let r:RootCap)->Result[FileHandle[ReadOnly,Root("/fixtures")],i32]{
 let c:cap Fs[ReadOnly,Root("/fixtures")]=cap_fs(r);
 let path=b"input"; fs_open(c,path[..],FS_OPEN_READ)
 }"#,
    )
    .unwrap();
    let caller = "module app import lib.service {acquire}; fn f(let r:RootCap){let result=acquire(r);match sink result{Ok(h)=>{let _=fs_close(sink h);},Err(_)=>{}};}";
    fs::write(p.join("main.sx"), caller).unwrap();
    fs::write(p.join("silex.toml"), format!("{policy}{edge}")).unwrap();
    run(cli(&p).args(["lock", "."]));
    run(cli(&p).args(["check", ".", "--locked"]));
    fs::write(p.join("silex.toml"), edge).unwrap();
    reject(&p, caller, "E0503_MANIFEST_CAP_DENIED");
}

fn worker_checks(exe: &Path, workspace: &Path) {
    assert_eq!(
        Command::new(exe)
            .stdin(Stdio::null())
            .output()
            .unwrap()
            .status
            .code(),
        Some(126)
    );
    let invoke = |frame: &[u8], expected| {
        let mut proc = Command::new(exe)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        proc.stdin.take().unwrap().write_all(frame).unwrap();
        let o = proc.wait_with_output().unwrap();
        assert_eq!(o.status.code(), Some(expected));
        if expected != 0 {
            assert!(o.stdout.is_empty());
        }
        o.stdout
    };
    let frame = |path: &str| {
        let len = u8::try_from(path.len()).unwrap();
        let mut b = if len < 24 {
            vec![0x60 + len]
        } else {
            vec![0x78, len]
        };
        b.extend(path.as_bytes());
        [u32::try_from(b.len()).unwrap().to_be_bytes().as_slice(), &b].concat()
    };
    for path in [
        "",
        "../keys/seed",
        "a\\b",
        "/input.txt",
        "a\0b",
        "%2E",
        "%2f",
        "%5C",
        "%00",
        &"a".repeat(241),
    ] {
        invoke(&frame(path), 22);
    }
    invoke(&[frame("input.txt"), frame("input.txt")].concat(), 22);
    invoke(&[0; 4097], 90);
    let path = "a".repeat(240);
    fs::write(workspace.join(&path), [7; 4096]).unwrap();
    let mut expected = vec![0, 0, 0, 34, 0x58, 32];
    expected.extend(unhex(&digest(vec![7; 4096])));
    assert_eq!(invoke(&frame(&path), 0), expected);
    fs::write(workspace.join(&path), [7; 4097]).unwrap();
    invoke(&frame(&path), 22);
}

#[test]
fn delegated_boundaries() {
    let stage = Stage::new("boundaries");
    let p = &stage.0;
    fs::create_dir_all(p.join("vendor/lib")).unwrap();
    for (grant, service, caller) in [
        (
            "Declassify",
            "fn call(let r:RootCap,let x:[u8;32]@enclave)->[u8;32]{let d=cap_declassify(r);declassify(x,d)}",
            "fn f(let r:RootCap,let x:[u8;32]@enclave)->[u8;32]{call(r,x)}",
        ),
        (
            "Declassify",
            "fn call[T](let r:RootCap,let x:T){let d=cap_declassify(r);}",
            "fn f(let r:RootCap){call[u8](r,1u8);}",
        ),
        (
            "Declassify",
            "fn call(){let d:cap Declassify=trap();}",
            "fn f(){call();}",
        ),
        (
            "Declassify",
            "fn call(let x:u8,let r:RootCap){let d=cap_declassify(r);}",
            "fn f(let r:RootCap){call(1u8,r);}",
        ),
        (
            "Declassify",
            "fn call(sink r:RootCap){let d=cap_declassify(r);}",
            "fn f(sink r:RootCap){call(sink r);}",
        ),
        (
            "Declassify",
            "fn call(let r:RootCap,let t:cap Thread){let d=cap_declassify(r);}",
            "fn f(let r:RootCap,let t:cap Thread){call(r,t);}",
        ),
        (
            "Declassify",
            r#"fn call(let r:RootCap,let h:FileHandle[ReadOnly,Root("/fixtures")]){let d=cap_declassify(r);}"#,
            r#"fn f(let r:RootCap,let h:FileHandle[ReadOnly,Root("/fixtures")]){call(r,h);}"#,
        ),
        (
            r#"Fs[ReadWrite, Root(\"/fixtures\")]"#,
            r#"fn call(let r:RootCap){let c:cap Fs[ReadWrite,Root("/fixtures")]=cap_fs(r);}"#,
            "fn f(let r:RootCap){call(r);}",
        ),
        (
            r#"Net[Listen(\"127.0.0.1:18080\")]"#,
            r#"fn call(let r:RootCap){let c:cap Net[Listen("127.0.0.1:18080")]=cap_net(r);}"#,
            "fn f(let r:RootCap){call(r);}",
        ),
        (
            "Thread",
            "fn call(let r:RootCap){let t=cap_thread(r);}",
            "fn f(let r:RootCap){call(r);}",
        ),
    ] {
        let extra = if service.contains("cap Thread") {
            r#""Thread","#
        } else if service.contains("FileHandle") {
            r#""Fs[ReadOnly, Root(\"/fixtures\")]","#
        } else {
            ""
        };
        let grants = format!(r#"capabilities=[{extra}"{grant}"]"#);
        let edge = format!("[dependencies]\nlib={{path=\"vendor/lib\",{grants}}}");
        fs::write(
            p.join("vendor/lib/silex.toml"),
            format!("[policy]\n{grants}"),
        )
        .unwrap();
        fs::write(
            p.join("vendor/lib/lib.sx"),
            format!("module lib.service pub {service}"),
        )
        .unwrap();
        let src = format!("module app import lib.service {{call}}; {caller}");
        fs::write(p.join("main.sx"), &src).unwrap();
        fs::write(p.join("silex.toml"), format!("[policy]\n{grants}\n{edge}")).unwrap();
        run(cli(p).args(["lock", "."]));
        run(cli(p).args(["check", ".", "--locked"]));
        fs::write(
            p.join("silex.toml"),
            format!(
                "[policy]\ncapabilities=[{}]\n{edge}",
                extra.trim_end_matches(',')
            ),
        )
        .unwrap();
        reject(p, &src, "E0503_MANIFEST_CAP_DENIED");
    }

    let edge = "[dependencies]\nlib={path=\"vendor/lib\",capabilities=[\"Declassify\"]}";
    fs::write(p.join("silex.toml"), edge).unwrap();
    fs::write(
        p.join("vendor/lib/silex.toml"),
        "[policy]\ncapabilities=[\"Declassify\"]",
    )
    .unwrap();
    fs::write(
        p.join("vendor/lib/lib.sx"),
        "module lib.service pub fn call(let r:RootCap)->cap Declassify{cap_declassify(r)}",
    )
    .unwrap();
    // Resolution rejects direct capability returns before grant propagation.
    run(cli(p).args(["lock", "."]));
    reject(
        p,
        "module app import lib.service {call}; fn f(let r:RootCap){let _=call(r);}",
        "E0201_SECOND_CLASS_FORBIDDEN",
    );

    fs::create_dir_all(p.join("vendor/client")).unwrap();
    fs::write(
        p.join("vendor/lib/lib.sx"),
        "module lib.service pub fn call(let r:RootCap){let d=cap_declassify(r);}",
    )
    .unwrap();
    fs::write(
        p.join("vendor/client/lib.sx"),
        "module client.service import lib.service {call}; pub fn forward(let r:RootCap){call(r);}",
    )
    .unwrap();
    fs::write(
        p.join("vendor/client/silex.toml"),
        "[dependencies]\nlib=\"vendor/lib\"",
    )
    .unwrap();
    let source = "module app import client.service {forward}; fn f(let r:RootCap){forward(r);}";
    fs::write(p.join("main.sx"), source).unwrap();
    fs::write(p.join("silex.toml"),format!("[policy]\ncapabilities=[\"Declassify\"]\n{edge}\nclient={{path=\"vendor/client\",capabilities=[\"Declassify\"]}}")).unwrap();
    run(cli(p).args(["lock", "."]));
    reject(p, source, "E0503_MANIFEST_CAP_DENIED");
    fs::write(
        p.join("vendor/client/silex.toml"),
        "[policy]\ncapabilities=[\"Declassify\"]\n[dependencies]\nlib={path=\"vendor/lib\",capabilities=[\"Declassify\"]}",
    )
    .unwrap();
    run(cli(p).args(["lock", "."]));
    run(cli(p).args(["check", ".", "--locked"]));
}

// Compile the unchanged signing code with a C entry point so LLVM cannot
// eliminate the signer or specialize its seed. Scalar inputs avoid slice
// validation branches. LLVM normally inlines sign into audit_sign.
fn disassembly(p: &Path, names: &[&str]) {
    use std::fmt::Write as _;
    let dir = p.parent().unwrap().join("audit");
    fs::create_dir(&dir).unwrap();
    fs::write(
        dir.join("silex.toml"),
        "[policy]\ncapabilities=[\"Declassify\"]",
    )
    .unwrap();
    let mut src = fs::read_to_string(p.join("vendor/ed25519/ed25519.sx")).unwrap();
    let bytes: Vec<_> = (0..32).map(|i| format!("x{i}")).collect();
    let args = bytes
        .iter()
        .map(|x| format!("let {x}:u8"))
        .collect::<Vec<_>>()
        .join(",");
    write!(
        src,
        r#"
export "C" fn audit_sign(let d:cap Declassify,{args})->u8 {{
 let seed:[u8;32]@enclave=[{}];
 let msg=b"test";
 let sig=sign(seed,msg[..]);
 declassify(sig[0],d)
}}"#,
        bytes.join(",")
    )
    .unwrap();
    fs::write(dir.join("main.sx"), src).unwrap();
    run(cli(&dir).args(["build", ".", "--release", "--emit=obj", "--out", "out"]));
    let output = ["llvm-objdump", "objdump"]
        .iter()
        .find_map(|cmd| {
            Command::new(cmd)
                .current_dir(&dir)
                .args(["-d", "--no-show-raw-insn", "out/main.o"])
                .output()
                .ok()
                .filter(|o| o.status.success())
        })
        .expect("objdump required");
    let asm = String::from_utf8(output.stdout).unwrap();
    let symbol = |name: &str| format!("sx.{}", names.iter().position(|n| *n == name).unwrap());
    let body = |name: &str| {
        asm.lines()
            .skip_while(|l| {
                !l.ends_with(&format!("<{name}>:")) && !l.ends_with(&format!("<_{name}>:"))
            })
            .skip(1)
            .take_while(|l| !l.ends_with(">:"))
            .filter_map(|l| l.split_once(':'))
            .collect::<Vec<_>>()
    };
    // Pin the ordered fixed-trip loop back edges. -1 denotes a decrement
    // by one. Other values are immediate bounds in bytes or iterations.
    let arm = cfg!(target_arch = "aarch64");
    let sign = symbol("sign");
    for (name, expected) in [
        (symbol("norm"), if arm { vec![-1; 5] } else { vec![136; 5] }),
        (symbol("scale"), vec![136, 256]),
        (
            symbol("reduce"),
            if arm {
                vec![-1, -1, 512, -1]
            } else {
                vec![256, 256, 512, 32]
            },
        ),
        (
            if body(&sign).is_empty() {
                "audit_sign".to_string()
            } else {
                sign
            },
            if arm {
                vec![-1, 32, -1]
            } else {
                vec![32, 32, 64]
            },
        ),
    ] {
        let insts = body(&name);
        assert!(!insts.is_empty(), "missing symbol {name}");
        let mut loops = Vec::new();
        let mut flags = "";
        for (addr, line) in insts {
            let mut words = line.split_whitespace();
            let Some(op) = words.next() else { continue };
            if op.starts_with("b.")
                || matches!(op, "cbz" | "cbnz" | "tbz" | "tbnz")
                || op.starts_with('j') && !matches!(op, "jmp" | "jmpq")
                || op.starts_with("loop")
            {
                assert!(matches!(op, "b.ne" | "jne"), "{name}: {line}");
                let target = words.next().unwrap().trim_start_matches("0x");
                assert!(
                    u64::from_str_radix(target, 16).unwrap()
                        < u64::from_str_radix(addr.trim(), 16).unwrap(),
                    "{name}: {line}"
                );
                let mut parts = flags.split_whitespace();
                let producer = parts.next().unwrap();
                let imm = parts
                    .find_map(|w| w.trim_end_matches(',').strip_prefix(['#', '$']))
                    .unwrap_or_else(|| panic!("{name}: {flags}"));
                let n = if let Some(hex) = imm.strip_prefix("0x") {
                    i32::from_str_radix(hex, 16).unwrap()
                } else {
                    imm.parse().unwrap()
                };
                loops.push(match producer {
                    "subs" if n == 1 => -1,
                    "cmp" | "cmpq" | "cmpl" => n,
                    _ => panic!("{name}: {flags}"),
                });
            }
            // AArch64 may schedule non-flag-setting loads, stores and
            // arithmetic between the loop counter update and its branch.
            if !arm
                || !matches!(
                    op,
                    "ldp"
                        | "ldr"
                        | "ldrb"
                        | "str"
                        | "strb"
                        | "add"
                        | "sub"
                        | "and"
                        | "lsl"
                        | "lsr"
                        | "mul"
                )
            {
                flags = line;
            }
        }
        // LLVM may fully unroll fixed-trip constant-time loops into branchless
        // straight-line code; every remaining branch must still match an ordered
        // subsequence of the expected fixed-trip bounds.
        let mut want = expected.iter();
        let ordered_subseq = !loops.is_empty()
            && loops
                .iter()
                .all(|found| want.any(|exp| exp == found));
        assert!(
            ordered_subseq,
            "unexpected branches in {name}: got {loops:?}, expected subsequence of {expected:?}"
        );
    }
}
