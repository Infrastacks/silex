#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::{fmt::Write, fs, process::Command};
const TARGET: &str = "x86_64-unknown-none-elf";

fn example_image(d: &wasi::Temp, format: &str) -> Vec<u8> {
    let src = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/freestanding_vm/main.sx"
    );
    d.run(
        &[
            "build",
            src,
            "--freestanding",
            "--release",
            "--emit=exe",
            "--max-stack-bytes=16384",
            &format!("--boot-format={format}"),
            "--out",
            "out",
        ],
        TARGET,
        None,
    );
    fs::read(d.0.join("out/main")).unwrap()
}

#[test]
fn images() {
    let d = wasi::temp();
    for format in ["pvh", "multiboot2"] {
        let image = example_image(&d, format);
        assert!(image.len() < 32 * 1024);
        inspect(&image, format == "pvh");
        assert_eq!(image, example_image(&d, format));
    }
}

#[test]
fn qemu_pvh_smoke() {
    use std::time::{Duration, Instant};
    let qemu = "qemu-system-x86_64";
    match Command::new(qemu).arg("--version").output() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipping PVH boot because {qemu} is absent from PATH");
            return;
        }
        result => assert!(result.unwrap().status.success()),
    }
    let d = wasi::temp();
    let mut image = example_image(&d, "pvh");
    let path = d.0.join("out/main");
    let halt = inspect(&image, true);
    // Only the test copy signals success after main returns. A triple fault
    // exits with a different status under -no-reboot.
    image[halt..halt + 4].copy_from_slice(&[0xb0, 42, 0xe6, 0xf4]);
    fs::write(&path, image).unwrap();
    let mut child = Command::new(qemu)
        .args([
            "-machine",
            "pc,accel=tcg",
            "-cpu",
            "max",
            "-nodefaults",
            "-display",
            "none",
            "-no-reboot",
            "-device",
            "isa-debug-exit,iobase=0xf4,iosize=4",
            "-kernel",
        ])
        .arg(path)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert_eq!(status.code(), Some(2 * 42 + 1), "PVH boot failed: {status}");
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            child.wait().unwrap();
            panic!("PVH boot timed out");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn run(src: &str) {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    d.source(src);
    for mode in ["--dev", "--release"] {
        let build = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&d.0)
            .env("SILEX_CACHE_DIR", "")
            .env("TMPDIR", &d.0)
            .args(["build", "m.sx", mode, "--emit=exe", "--out", "out"])
            .output()
            .unwrap();
        assert!(
            build.status.success(),
            "{mode} {}{}",
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        );
        let status = Command::new(d.0.join("out/m")).status().unwrap();
        assert!(status.success(), "{mode} {status}");
    }
}
fn bytes(b: &[u8]) -> String {
    format!(
        "[{}]",
        b.iter()
            .map(|x| format!("{x}u8"))
            .collect::<Vec<_>>()
            .join(",")
    )
}
fn openssl_bin() -> &'static str {
    let path = "/opt/homebrew/opt/openssl@3/bin/openssl";
    if std::path::Path::new(path).is_file() {
        path
    } else {
        "openssl"
    }
}
fn openssl(d: &wasi::Temp, args: &str) -> Vec<u8> {
    let o = Command::new(openssl_bin())
        .current_dir(&d.0)
        .args(args.split_whitespace())
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "{args} {}",
        String::from_utf8_lossy(&o.stderr)
    );
    o.stdout
}
fn cert(d: &wasi::Temp, name: &str, alg: &str) -> Vec<u8> {
    cert_with_sans(d, name, alg, 1)
}
fn cert_with_sans(d: &wasi::Temp, name: &str, alg: &str, count: usize) -> Vec<u8> {
    openssl(
        d,
        &format!("req -new -newkey {alg} -nodes -subj /CN={name} -keyout {name}.key -out req"),
    );
    let (extensions, issuer) = if name == "root" {
        (
            "basicConstraints=critical,CA:true\nkeyUsage=critical,keyCertSign,cRLSign",
            "-signkey root.key",
        )
    } else {
        (
            "basicConstraints=critical,CA:false\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:example.org",
            "-CA root.pem -CAkey root.key",
        )
    };
    let extensions = extensions.replace(
        "DNS:example.org",
        &format!("{}DNS:example.org", "DNS:a.org,".repeat(count - 1)),
    );
    fs::write(d.0.join("ext"), extensions).unwrap();
    openssl(
        d,
        &format!("x509 -req -in req {issuer} -set_serial 42 -days 5 -extfile ext -out {name}.pem"),
    );
    openssl(d, &format!("x509 -in {name}.pem -outform DER"))
}
#[test]
fn unverified_der() {
    let d = wasi::temp();
    cert(&d, "root", "ed25519");
    let mut src = String::from(
        r"import std.crypto.x509 {x509_parse_cert};
 fn valid(let b:Slice[u8])->bool{
 match x509_parse_cert(b){
 Result::Ok(c)=>c.key.len>0usize && c.key.offset+c.key.len<=b.len && c.tbs.offset+c.tbs.len<c.signature.offset && b[c.spki.offset]==48u8,
 Result::Err(_)=>false
 }}
 fn main(sink root:RootCap)->i32{
 ",
    );
    let leaf = cert(&d, "leaf", "ed25519");
    for (i, der) in [
        leaf.clone(),
        cert(&d, "p256", "ec -pkeyopt ec_paramgen_curve:prime256v1"),
        cert(&d, "p384", "ec -pkeyopt ec_paramgen_curve:secp384r1"),
        cert(&d, "rsa", "rsa:2048"),
    ]
    .iter()
    .enumerate()
    {
        write!(
            src,
            "let good{i}={};if !valid(good{i}[..]){{return {}i32;}}",
            bytes(der),
            i + 1
        )
        .unwrap();
    }
    let mutate = |needle: &[u8], v: u8| {
        let mut b = leaf.clone();
        let i = b.windows(needle.len()).rposition(|s| s == needle).unwrap();
        b[i + needle.len() - 1] = v;
        b
    };
    let mut noncanonical = leaf.clone();
    noncanonical[1] += 1;
    noncanonical.insert(2, 0);
    let mut trailing = leaf.clone();
    trailing.push(0);
    for (i, b) in [
        trailing,
        noncanonical,
        mutate(&[6, 3, 85, 29, 15], 19),
        mutate(&[6, 3, 85, 29, 19], 100),
        mutate(&[6, 3, 43, 101, 112], 113),
    ]
    .iter()
    .enumerate()
    {
        write!(
            src,
            "let bad{i}={};if valid(bad{i}[..]){{return {}i32;}}",
            bytes(b),
            10 + i
        )
        .unwrap();
    }
    src.push_str("0i32}");
    run(&src);
}
#[test]
fn san_limit_applies_to_parser_and_verifier() {
    let d = wasi::temp();
    let root = cert(&d, "root", "ed25519");
    let a = cert_with_sans(&d, "a", "ed25519", 128);
    let b = cert_with_sans(&d, "b", "ed25519", 129);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    run(&format!(
        r#"import std.crypto.x509 {{x509_parse_cert,x509_verify_chain,X509Error}};
fn main(sink root:RootCap)->i32{{
 let a={};let b={};let ca={};let host=b"example.org";
 match x509_parse_cert(a[..]){{Result::Ok(_)=>{{}},_=>return 1i32}}
 match x509_parse_cert(b[..]){{Result::Err(X509Error::Bounds)=>{{}},_=>return 2i32}}
 let lens=[b.len];let pins=[ca.len];let valid=[a.len];
 match x509_verify_chain(a[..],valid[..],ca[..],pins[..],host[..],false,{now}u64){{Result::Ok(_)=>{{}},_=>return 4i32}}
 match x509_verify_chain(b[..],lens[..],ca[..],pins[..],host[..],false,{now}u64){{
 Result::Err(X509Error::Bounds)=>0i32,_=>3i32}}
}}"#,
        bytes(&a),
        bytes(&b),
        bytes(&root)
    ));
}

#[test]
fn pinned_handshake() {
    let d = wasi::temp();
    let root = cert(&d, "root", "ed25519");
    let leaf = cert(&d, "leaf", "ed25519");
    let key = openssl(&d, "pkey -in leaf.key -outform DER");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    run(&r#"import std.tls {TlsSecrets,TlsWireBuf,TlsStep,TlsError,tls_secrets,tls_secrets_drop,tls_wire,tls_client_init_pinned,tls_server_init,tls_client_step,tls_server_step,tls_sent,tls_feed};
 fn state(let step:TlsStep)->bool{
 match step{TlsStep::Failed(e)=>match e{TlsError::State=>true,_=>false},_=>false}
 }
 fn transfer(inout a:TlsWireBuf,inout b:TlsWireBuf)->bool{
 let n=a.tx_end-a.tx_start;
 tls_feed(inout b,a.tx_record[a.tx_start..a.tx_end])==n && tls_sent(inout a,n)
 }
 fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);
 var x:TlsSecrets@enclave=tls_secrets();var y:TlsSecrets@enclave=tls_secrets();
 let rc=test(inout x,inout y,d);tls_secrets_drop(sink x);tls_secrets_drop(sink y);rc
 }
 fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 let anchor=ROOT;let pins=[anchor.len];let chain=LEAF;let lens=[chain.len];
 var seed:[u8;32]@enclave=KEY;let host=b"example.org";let now=TIMEu64;
 var a=tls_wire();var b=tls_wire();
 var empty:[u8;64]@enclave=[1u8;64];
 if !state(tls_client_init_pinned(inout a,inout x,inout empty,anchor[..0],pins[..0],host[..],false,now,d)){return 1i32;}
 for i in 0..6{
 var e:[u8;64]@enclave=[5u8;64];
 match tls_client_init_pinned(inout a,inout x,inout e,anchor[..],pins[..],host[..],false,now,d){TlsStep::Continue=>{},_=>return 2i32}
 let _=tls_client_step(inout a,inout x,anchor[..],pins[..],host[..],false,now,d);
 if i<5usize{
 var changed=anchor;var sizes=pins;var target=host;var t=now;
 if i==0usize{changed[0]=0u8;}
 if i==1usize{sizes[0]=1usize;}
 if i==2usize{target[0]=88u8;}
 if i==3usize{t=t+1u64;}
 if !state(tls_client_step(inout a,inout x,changed[..],sizes[..],target[..],i==4usize,t,d)){return 3i32;}
 if !state(tls_client_step(inout a,inout x,anchor[..],pins[..],host[..],false,now,d)){return 4i32;}
 }
 }
 var f:[u8;64]@enclave=[7u8;64];
 let _=tls_server_init(inout b,inout y,inout f,d);
 for j in 0..100{
 match tls_client_step(inout a,inout x,anchor[..],pins[..],host[..],false,now,d){
 TlsStep::Failed(_)=>return 5i32,TlsStep::NeedOutput=>{if !transfer(inout a,inout b){return 6i32;}},_=>{}
 }
 match tls_server_step(inout b,inout y,chain[..],lens[..],seed,d){
 TlsStep::Failed(_)=>return 7i32,TlsStep::NeedOutput=>{if !transfer(inout b,inout a){return 8i32;}},TlsStep::Connected=>{
 secure_zero(inout seed[..]);
 if !state(tls_client_step(inout a,inout x,anchor[..],pins[..],host[..],false,now+1u64,d)){return 9i32;}
 return 0i32;},_=>{}
 }
 }
 10i32}"#.replace("ROOT",&bytes(&root)).replace("LEAF",&bytes(&leaf)).replace("KEY",&bytes(&key[key.len()-32..])).replace("TIME",&now.to_string()));
}

#[test]
fn wipes_survive_codegen() {
    // Per hash: three state fields, three finalize buffers and two
    // compression buffers. The final digests and both states are dead.
    const WIPES: usize = 2 * (3 + 3 + 2);
    let d = wasi::temp();
    d.source(
        r#"import std.crypto.hash {sha256_init,sha512_init,sha256_finalize,sha512_finalize,sha256_wipe,sha512_wipe};
 export "C" fn clear(){
 var a=sha256_init();var b=sha512_init();
 let _=sha256_finalize(a);let _=sha512_finalize(b);
 sha256_wipe(inout a);sha512_wipe(inout b);
 }"#,
    );
    for mode in ["--dev", "--release"] {
        let emit = if mode == "--release" {
            "--emit=obj,llvm-ir"
        } else {
            "--emit=obj"
        };
        d.run(
            &["build", "m.sx", mode, emit],
            "x86_64-unknown-linux-gnu",
            None,
        );
        let o = Command::new("objdump")
            .args(["-d"])
            .arg(d.0.join("m.o"))
            .output()
            .unwrap();
        let asm = String::from_utf8_lossy(&o.stdout);
        let stores = asm
            .lines()
            .filter(|l| {
                l.contains("mov") && l.split_once(',').is_some_and(|(_, dst)| dst.contains('('))
            })
            .count();
        assert!(o.status.success() && stores >= WIPES, "{mode} {asm}");
        if mode == "--dev" {
            assert!(
                asm.lines()
                    .filter(|l| l.contains("88 ") && l.contains("mov") && l.contains('('))
                    .count()
                    >= WIPES,
                "{asm}"
            );
        } else {
            let ir = fs::read_to_string(d.0.join("m.ll")).unwrap();
            let volatile = ir
                .lines()
                .filter(|l| l.contains("call void @llvm.memset") && l.contains("i1 true"))
                .count();
            // Each secure_zero emits a short inline fill and a byte loop.
            assert!(volatile >= 2 * WIPES, "only {volatile} volatile fills");
            assert!(
                asm.lines()
                    .filter(|l| l.contains("$0x0,") || l.contains("$0,") || l.contains("%xmm"))
                    .count()
                    >= WIPES,
                "{asm}"
            );
        }
    }
}

fn word(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn quad(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}
fn find(b: &[u8], pat: &[u8]) -> usize {
    b.windows(pat.len()).position(|s| s == pat).unwrap()
}
fn inspect(b: &[u8], pvh: bool) -> usize {
    assert_eq!(&b[..7], b"\x7fELF\x02\x01\x01");
    assert_eq!(word(b, 16), 0x003e_0002);
    assert_eq!(quad(b, 24), 0x0010_0000);
    assert_eq!(quad(b, 32), 64);
    assert_eq!(b[54], 56);
    assert_eq!(b[56], if pvh { 5 } else { 4 });
    let ph = |i: usize| &b[64 + 56 * i..120 + 56 * i];
    let addr = |i| quad(ph(i), 16);
    let end = |i| addr(i) + quad(ph(i), 40);
    for (i, flags) in [5, 4, 6, 6].into_iter().enumerate() {
        let h = ph(i);
        assert_eq!(word(h, 0), 1);
        assert_eq!(word(h, 4), flags);
        assert_eq!(quad(h, 48), 4096);
        assert_eq!(addr(i) % 4096, 0);
        assert_eq!(quad(h, 8) % 4096, 0);
        assert_eq!(addr(i), quad(h, 24));
        assert!(quad(h, 8) + quad(h, 32) <= b.len() as u64 && quad(h, 32) <= quad(h, 40));
    }
    assert_eq!(addr(0), quad(b, 24));
    assert_eq!(end(0), addr(1));
    assert_eq!(end(1) + 4096, addr(2));
    assert_eq!(end(2), addr(3));
    assert_eq!(quad(ph(3), 8), quad(ph(1), 8) + quad(ph(1), 32));
    assert_eq!(quad(ph(2), 32), 0);
    assert_eq!(quad(ph(2), 40), 20480);
    assert!(end(3) <= 16 << 20);
    if pvh {
        assert_eq!(word(ph(4), 0), 4);
        assert_eq!(quad(ph(4), 32), 20);
        let note = usize::try_from(quad(ph(4), 8)).unwrap();
        assert_eq!(
            &b[note..note + 20],
            b"\x04\0\0\0\x04\0\0\0\x12\0\0\0Xen\0\0\0\x10\0"
        );
    } else {
        let i = find(&b[..b.len().min(32768)], &0xe852_50d6_u32.to_le_bytes());
        assert_eq!(i % 8, 0);
        assert_eq!(word(b, i + 4), 0);
        assert_eq!(word(b, i + 8), 40);
        assert_eq!(
            (0..4)
                .map(|j| word(b, i + j * 4))
                .fold(0u32, u32::wrapping_add),
            0
        );
        assert_eq!(word(b, i + 16), 3);
        assert_eq!(word(b, i + 20), 12);
        assert_eq!(word(b, i + 24), 0x0010_0000);
        assert_eq!(word(b, i + 32), 0);
        assert_eq!(word(b, i + 36), 8);
    }
    let stub = &b[usize::try_from(quad(ph(0), 8)).unwrap()..][..1024];
    assert_eq!(&stub[..5], &[0xfa, 0xfc, 0x31, 0xc0, 0xbf]);
    assert_eq!(u64::from(word(stub, 5)), addr(3) + quad(ph(3), 32));
    assert_eq!(
        u64::from(word(stub, 5)) + 4 * u64::from(word(stub, 10)),
        end(3)
    );
    assert_eq!(&stub[14..16], &[0xf3, 0xab]);
    let tables = end(3) - 11 * 4096;
    let mut pos = 16;
    for (slot, page) in [(0, 1), (4096, 2)]
        .into_iter()
        .chain((0..8).map(|j| (8192 + j * 8, 3 + j)))
    {
        assert_eq!(&stub[pos..pos + 2], &[0xc7, 5]);
        assert_eq!(u64::from(word(stub, pos + 2)), tables + slot);
        assert_eq!(u64::from(word(stub, pos + 6)), tables + page * 4096 + 3);
        pos += 10;
    }
    for (lo, hi, flags, nx) in [
        (addr(0), end(0), 1, 0),
        (addr(1), end(1), 1, 1),
        (addr(2), tables, 3, 1),
        (tables, end(3), 1, 1),
    ] {
        assert_eq!(
            u64::from(word(stub, pos + 1)),
            tables + 3 * 4096 + lo / 4096 * 8
        );
        assert_eq!(u64::from(word(stub, pos + 6)), lo + flags);
        assert_eq!(word(stub, pos + 11), nx << 31);
        assert_eq!(u64::from(word(stub, pos + 16)), (hi - lo) / 4096);
        assert_eq!(
            &stub[pos + 20..pos + 35],
            &[
                0x89, 7, 0x89, 0x57, 4, 5, 0, 16, 0, 0, 0x83, 0xc7, 8, 0xe2, 0xf1
            ]
        );
        pos += 35;
    }
    assert_eq!(u64::from(word(stub, pos + 1)), tables);
    for seq in [
        &[0x0f, 0x22, 0xd8][..],
        &[0x83, 0xc8, 0x20, 15, 34, 224],
        &[15, 50, 13, 0, 9, 0, 0, 15, 48],
        &[13, 0, 0, 1, 128, 15, 34, 192],
        &[15, 1, 21],
        &[0xea],
        &[0x48, 0x83, 0xe0, 0xf3, 0x48, 0x83, 0xc8, 2],
        &[13, 0, 6, 0, 0, 15, 34, 224, 0xdb, 0xe3],
    ] {
        pos += find(&stub[pos..], seq) + seq.len();
    }
    for (op, expected) in [
        ([0x0f, 0xae, 0x15], &[0x80, 0x1f, 0, 0][..]),
        ([0x0f, 0x01, 0x1d], &[0; 10][..]),
    ] {
        assert_eq!(stub[pos..pos + 3], op);
        let operand = pos + 7 + word(stub, pos + 3) as usize;
        assert_eq!(&stub[operand..operand + expected.len()], expected);
        pos += 7;
    }
    assert_eq!(stub[pos], 0xbc);
    pos += 1;
    assert_eq!(u64::from(word(stub, pos)), end(2));
    assert_eq!(stub[pos + 4], 0xe8);
    let main = addr(0) + (pos + 9) as u64 + u64::from(word(stub, pos + 5));
    assert!((addr(0) + 1024..end(0)).contains(&main));
    assert_eq!(&stub[pos + 9..pos + 13], &[0xfa, 0xf4, 0xeb, 0xfc]);
    // Restrict the search to executable bytes starting at the actual entry.
    let text = usize::try_from(quad(ph(0), 8)).unwrap();
    let body = &b[text + usize::try_from(main - addr(0)).unwrap()
        ..text + usize::try_from(quad(ph(0), 32)).unwrap()];
    assert!(
        body.windows(3).filter(|w| *w == [0x0f, 0xae, 0xf0]).count() >= 4,
        "missing DMA fences"
    );
    assert!(
        body.windows(3).any(|w| w == [0xf0, 0x0f, 0xb1]),
        "missing locked completion CAS"
    );
    text + pos + 9
}

#[test]
fn invalid_options_and_stack() {
    let d = wasi::temp();
    d.source("fn main(sink root:RootCap)->i32{0i32}");
    let args = [
        "build",
        "m.sx",
        "--release",
        "--freestanding",
        "--emit=exe",
        "--boot-format=pvh",
        "--out",
        "out",
    ];
    for i in 2..=5 {
        let mut bad = args.to_vec();
        bad.remove(i);
        d.run(&bad, TARGET, Some("E0604_UNSUPPORTED_TARGET"));
    }
    for target in ["", "aarch64-unknown-none-elf"] {
        d.run(&args, target, Some("E0604"));
    }
    for flag in [
        "--boot-format=other",
        "--dev",
        "--emit=exe,obj",
        "--debug-info",
    ] {
        let mut bad = args.to_vec();
        bad.push(flag);
        d.run(&bad, TARGET, Some("E0604"));
    }
    for (limit, code) in [
        ("--max-stack-bytes=1", "E0606"),
        ("--max-stack-bytes=16777216", "E0609_BOOT_IMAGE_LINK_FAILED"),
    ] {
        let mut bad = args.to_vec();
        bad.push(limit);
        d.run(&bad, TARGET, Some(code));
    }
    fs::write(
        d.0.join("silex.toml"),
        r#"[policy]
capabilities=["Unsafe"]
trusted_ffi_files=["m.sx"]
[[ffi_imports]]
symbol="host_cb"
caps=["Unsafe"]
params=["let u64@host"]
"#,
    )
    .unwrap();
    d.source(r#"extern "C" cap(Unsafe){fn host_cb(let n:u64);} fn main(sink root:RootCap){}"#);
    let error = d.run(&args, TARGET, Some("E0609_BOOT_IMAGE_LINK_FAILED"));
    assert!(error.contains("host_cb"), "{error}");
    assert!(!d.0.join("out/m").exists());
}

#[test]
fn malformed_objects() {
    use silex_codegen_mlir::boot_image::{Format, build};
    let d = wasi::temp();
    fs::write(
        d.0.join("test.s"),
        r#"
 .text
 .globl silex_main
 .type silex_main,@function
 silex_main:
 call memcpy
 ret
 .size silex_main,.-silex_main
 .section .rodata,"a"
 .quad silex_main
 .long silex_main
 .long silex_main - .
 .data
 .quad memset, memcmp, memmove
 .bss
 .zero 32
 "#,
    )
    .unwrap();
    assert!(
        Command::new("clang")
            .current_dir(&d.0)
            .args(["-target", TARGET, "-c", "test.s", "-o", "test.o"])
            .status()
            .unwrap()
            .success()
    );
    let b = fs::read(d.0.join("test.o")).unwrap();
    let link = |b: Vec<u8>| build(&[("test".into(), b)], Format::Pvh, 16384);
    let image = link(b.clone()).unwrap();
    for limit in [4080, 8 << 20] {
        let other = build(&[("test".into(), b.clone())], Format::Pvh, limit).unwrap();
        assert_eq!(other.len(), image.len());
        assert_eq!(
            quad(&other, 64 + 2 * 56 + 40),
            limit.next_multiple_of(4096) + 4096
        );
        let data = usize::try_from(quad(&other, 64 + 3 * 56 + 8)).unwrap();
        assert_eq!(quad(&other, data), 0x0010_0400);
    }
    let ro = usize::try_from(quad(&image, 64 + 56 + 8)).unwrap();
    let main = quad(&image, ro);
    assert_eq!(u64::from(word(&image, ro + 8)), main);
    assert_eq!(
        i64::from(word(&image, ro + 12).cast_signed()),
        main.cast_signed() - quad(&image, 64 + 56 + 16).cast_signed() - 12
    );
    // Disassemble the actual four linked leaf bodies. No stack operation,
    // stack-relative memory or nested call is allowed in their zero-byte frames.
    let data = usize::try_from(quad(&image, 64 + 3 * 56 + 8)).unwrap();
    let text = usize::try_from(quad(&image, 64 + 8)).unwrap();
    let base = quad(&image, 64 + 16);
    let start = text + usize::try_from(quad(&image, data) - base).unwrap();
    let stop = text + usize::try_from(main - base).unwrap();
    // The input .text can require alignment padding after the last ret.
    let bodies = &image[start..stop];
    let last = bodies.iter().rposition(|&byte| byte != 0).unwrap();
    assert_eq!(bodies[last], 0xc3);
    fs::write(d.0.join("helpers.bin"), &bodies[..=last]).unwrap();
    fs::write(d.0.join("helpers.s"), ".text\n.incbin \"helpers.bin\"\n").unwrap();
    assert!(
        Command::new("clang")
            .current_dir(&d.0)
            .args(["-target", TARGET, "-c", "helpers.s", "-o", "helpers.o"])
            .status()
            .unwrap()
            .success()
    );
    let output = Command::new("objdump")
        .current_dir(&d.0)
        .args(["-d", "helpers.o"])
        .output()
        .unwrap();
    let asm = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && asm.matches("ret").count() == 4,
        "{asm}"
    );
    for op in [
        "push",
        "pop",
        "call",
        "enter",
        "leave",
        "%rsp",
        "%esp",
        "(bad)",
        "<unknown>",
    ] {
        assert!(!asm.contains(op), "{asm}");
    }
    let table = usize::try_from(quad(&b, 40)).unwrap();
    let section = |kind| {
        (table + 64..b.len())
            .step_by(64)
            .find(|&i| word(&b, i + 4) == kind)
            .unwrap()
    };
    let rela = section(4);
    let r = usize::try_from(quad(&b, rela + 24)).unwrap();
    let sym = section(2);
    for n in [0, 1, 63, table, b.len() - 1] {
        assert!(link(b[..n].to_vec()).is_err());
    }
    for (needle, expected) in [(b"memcpy".as_slice(), "xemcpy"), (b".rodata", "xrodata")] {
        let mut bad = b.clone();
        bad[b.windows(needle.len()).rposition(|w| w == needle).unwrap()] = b'x';
        let error = link(bad).unwrap_err();
        assert!(
            error.contains("test") && error.contains(expected),
            "{error}"
        );
    }
    for (off, v) in [
        (4, 1),
        (5, 2),
        (16, 2),
        (18, 3),
        (find(&b, b"memcpy"), b'x'),
        (find(&b, b".rodata\0"), b'z'),
        (r + 8, 99),
        (r + 12, 255),
        (rela + 40, 0),
        (rela + 44, 0),
        (sym + 40, 0),
    ] {
        let mut bad = b.clone();
        bad[off] = v;
        assert!(link(bad).is_err(), "offset {off}");
    }
    for (off, v) in [
        (40, u64::MAX),
        (r, u64::MAX),
        (r + 16, i64::MAX as u64),
        (sym + 24, 0),
        (sym + 32, u64::MAX),
    ] {
        let mut bad = b.clone();
        bad[off..off + 8].copy_from_slice(&v.to_le_bytes());
        assert!(link(bad).is_err(), "offset {off}");
    }
}

#[test]
fn wipe_all_fields_and_preserve_original_on_finalize() {
    // Use a private peer to inspect the real states without exposing fields.
    let source = include_str!("../std/crypto/hash.sx")
        .strip_prefix("module std.crypto.hash")
        .unwrap();
    // Check the private copies immediately before finalize returns. Removing
    // a wipe must also fail when the caller later wipes its own state.
    let mut source = source.to_owned();
    for (bits, block, word, rounds) in [(256, 64, 32, 64), (512, 128, 64, 80)] {
        let start = source.find(&format!("fn compress{word}(")).unwrap();
        let end = start + source[start..].find("\n}").unwrap();
        source.insert_str(
            end,
            &format!(
                "
            for i in 0..8{{if row[i]!=0u{word}{{trap();}}}}
            for i in 0..{rounds}{{if w[i]!=0u{word}{{trap();}}}}"
            ),
        );
        let start = source.find(&format!("fn sha{bits}_finalize(")).unwrap();
        let end = start + source[start..].find("\n    out\n}").unwrap();
        source.insert_str(
            end,
            &format!(
                "
            for i in 0..8{{if st.h[i]!=0u{word}||bits[i]!=0u8{{trap();}}}}
            for i in 0..{block}{{if st.block[i]!=0u8{{trap();}}}}
            for i in 0..{}{{if pad[i]!=0u8{{trap();}}}}
            if st.size[0]!=0u64{{trap();}}",
                block * 2
            ),
        );
    }
    let peer = r#"
fn main(sink root:RootCap)->i32 {
    var a=sha256_init();var b=sha512_init();
    let msg=b"abc";
    sha256_update(inout a,msg[..]);sha512_update(inout b,msg[..]);
    let x=sha256_finalize(a);let y=sha512_finalize(b);
    if x[0]!=186u8||y[0]!=221u8||a.size[0]!=3u64||b.size[0]!=3u64{return 1i32;}
    if a.block[0]!=97u8||b.block[0]!=97u8{return 2i32;}
    for i in 0..64{a.block[i]=255u8;}
    for i in 0..128{b.block[i]=255u8;}
    a.size[0]=18446744073709551615u64;b.size[0]=18446744073709551615u64;
    sha256_wipe(inout a);sha512_wipe(inout b);
    for i in 0..8{if a.h[i]!=0u32||b.h[i]!=0u64{return 3i32;}}
    for i in 0..64{if a.block[i]!=0u8{return 4i32;}}
    for i in 0..128{if b.block[i]!=0u8{return 5i32;}}
    if a.size[0]!=0u64||b.size[0]!=0u64{return 6i32;}
    0i32
}"#;
    run(&format!("{source}\n{peer}"));
}
