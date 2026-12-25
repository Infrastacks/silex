#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::{fmt::Write as _, process::Command};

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
fn hex(s: &str) -> String {
    bytes(&decode(s))
}
fn decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect::<Vec<_>>()
}

#[test]
fn authority() {
    assert_eq!(
        silex_ast::embedded_source_path("<std.crypto.hash>").as_deref(),
        Some("std/crypto/hash.sx")
    );
    let d = wasi::temp();
    d.grant("");
    d.source("import std.crypto.hash {ct_is_zero_enclave}; fn f(let a:Slice[u8]@enclave,let d:cap Declassify)->bool{ct_is_zero_enclave(a,d)}");
    for mode in ["--dev", "--release"] {
        d.run(
            &["build", "m.sx", mode, "--emit=obj", "--no-cache"],
            "",
            Some("E0503"),
        );
    }
}

#[test]
fn curves() {
    // C2SP/wycheproof testvectors_v1/ed25519_test.json, cases 3, 10 and 11.
    let wy_key = hex("7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa");
    let wy_sig = hex(
        "7c38e026f29e14aabd059a0f2db8b0cd783040609a8be684db12f82a27774ab07a9155711ecfaf7f99f277bad0c6ae7e39d4eef676573336a5c51eb6f946b30d",
    );
    // RFC 8032 section 7.1, second seed and one-byte message.
    let seed2 = hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    let sig2 = hex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    );
    let order = hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let pk = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let sig = hex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    let alice = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let public = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let bob = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let shared = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    run(&format!(
        r"
 import std.crypto.ed25519 {{ed25519_public_key,ed25519_sign,ed25519_verify}};
 import std.crypto.x25519 {{x25519_public_key,x25519_shared_secret}};
 import std.crypto.hash {{ct_eq,ct_eq_enclave,ct_is_zero_enclave}};
 fn main(sink root:RootCap)->i32{{
 let d=cap_declassify(root);var seed:[u8;32]@enclave={seed};let pk={pk};let sig={sig};var key=[0u8;32];var s=[0u8;64];let m=[0u8;32];
 if !ed25519_public_key(seed[..],inout key[..],d)||!ct_eq(key[..],pk[..]){{return 1i32;}}
 if !ed25519_sign(seed[..],m[..0],inout s[..],d)||!ct_eq(s[..],sig[..]){{return 2i32;}}
 if !ed25519_verify(pk[..],m[..0],s[..])||ed25519_verify(pk[..],m[..1],s[..]){{return 3i32;}}
 let order={order};s[0]=s[0]^1u8;if ed25519_verify(pk[..],m[..0],s[..]){{return 8i32;}}s[0]=s[0]^1u8;
 for i in 0..32{{s[32+i]=order[i];}}if ed25519_verify(pk[..],m[..0],s[..]){{return 9i32;}}
 var id=[0u8;32];id[0]=1u8;var forged=[0u8;64];forged[0]=1u8;
 if ed25519_verify(id[..],m[..0],forged[..]){{return 10i32;}}
 id[31]=128u8;if ed25519_verify(id[..],m[..0],forged[..]){{return 11i32;}}
 s[63]=255u8;if ed25519_verify(pk[..],m[..0],s[..]){{return 4i32;}}
 let wy={wy_key};let good={wy_sig};let testmsg=[84u8,101u8,115u8,116u8];let badmsg=[63u8];var badsig=[0u8;64];
 if !ed25519_verify(wy[..],testmsg[..],good[..])||ed25519_verify(wy[..],badmsg[..],badsig[..]){{return 12i32;}}
 badsig[32]=1u8;if ed25519_verify(wy[..],badmsg[..],badsig[..]){{return 13i32;}}
 var second:[u8;32]@enclave={seed2};let second_sig={sig2};let msg2=[114u8];
 if !ed25519_sign(second[..],msg2[..],inout s[..],d)||!ct_eq(s[..],second_sig[..]){{return 14i32;}}
 secure_zero(inout second[..]);
 var a:[u8;32]@enclave={alice};let expected={public};var b={bob};var secret:[u8;32]@enclave=[0u8;32];let value={shared};
 if !x25519_public_key(a[..],inout key[..],d)||!ct_eq(key[..],expected[..]){{return 5i32;}}
 if !x25519_shared_secret(a[..],b[..],inout secret[..],d)||!ct_eq_enclave(secret[..],value[..],d){{return 6i32;}}
 b[31]=b[31]^128u8;if !x25519_shared_secret(a[..],b[..],inout secret[..],d)||!ct_eq_enclave(secret[..],value[..],d){{return 15i32;}}
 if x25519_shared_secret(a[..],m[..],inout secret[..],d)||!ct_is_zero_enclave(secret[..],d){{return 7i32;}}
 secure_zero(inout a[..]);secure_zero(inout seed[..]);secure_zero(inout secret[..]);0i32
 }}"
    ));
}

#[test]
fn hashes_and_keys() {
    let mut src = String::from(
        "import std.crypto.hash {ct_eq,ct_eq_enclave,sha256,sha256_init,sha256_update,sha256_clone,sha256_finalize,sha384,sha384_init,sha384_update,sha384_clone,sha384_finalize,sha512,sha512_init,sha512_update,sha512_clone,sha512_finalize};import std.crypto.hkdf {hmac_sha256,hkdf_extract_sha256,hkdf_expand_sha256,hkdf_expand_label_sha256,hmac_sha384,hkdf_extract_sha384,hkdf_expand_sha384,hkdf_expand_label_sha384}; fn main(sink root:RootCap)->i32{let d=cap_declassify(root);let abc=[97u8,98u8,99u8];let long=[97u8;257];",
    );
    for (n, empty, short, long) in [
        (
            256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "e8d95cc2b4bc198c54b40bd214df958afb65f5e73d2c2eafe0593cf5c635c1f0",
        ),
        (
            384,
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
            "2b18aee790b03d49f71d4c036bdc8dc3216660f29f92978768f7b7844a36986a400b98186a294af656dc54985dd77e87",
        ),
        (
            512,
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            "17fa1d01865805f9e657c5f5088754d19913eb418577b03cd040b99e5e1354fd31d0d7f24b5474c62b49e3271860859510909685c5811eba23b06e1e3369899d",
        ),
    ] {
        let (a, b, c) = (hex(empty), hex(short), hex(long));
        write!(src,r"
let a{n}={a};let b{n}={b};let c{n}={c};
let e{n}=sha{n}(abc[..0]);let h{n}=sha{n}(abc[..]);let l{n}=sha{n}(long[..]);
if !ct_eq(e{n}[..],a{n}[..])||!ct_eq(h{n}[..],b{n}[..])||!ct_eq(l{n}[..],c{n}[..]){{return 1i32;}}
var st{n}=sha{n}_init();sha{n}_update(inout st{n},long[..111]);var copy{n}=sha{n}_clone(st{n});sha{n}_update(inout copy{n},long[111..]);
let v{n}=sha{n}_finalize(copy{n});if !ct_eq(v{n}[..],c{n}[..]){{return 2i32;}}
").unwrap();
    }
    for (n, count, digest) in [
        (
            256,
            55,
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
        ),
        (
            256,
            56,
            "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a",
        ),
        (
            256,
            63,
            "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34",
        ),
        (
            256,
            64,
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
        ),
        (
            384,
            111,
            "3c37955051cb5c3026f94d551d5b5e2ac38d572ae4e07172085fed81f8466b8f90dc23a8ffcdea0b8d8e58e8fdacc80a",
        ),
        (
            384,
            112,
            "187d4e07cb306103c69967bf544d0dfbe9042577599c73c330abc0cb64c61236d5ed565ee19119d8c31779a38f791fcd",
        ),
        (
            384,
            127,
            "9bd06b1763c2cf7aef40e795dc65bc96d59c41b537f3ad72ebdefd485476b5717c1aeb37c327fe9c1831b12b9efd08ae",
        ),
        (
            384,
            128,
            "edb12730a366098b3b2beac75a3bef1b0969b15c48e2163c23d96994f8d1bef760c7e27f3c464d3829f56c0d53808b0b",
        ),
        (
            512,
            111,
            "fa9121c7b32b9e01733d034cfc78cbf67f926c7ed83e82200ef86818196921760b4beff48404df811b953828274461673c68d04e297b0eb7b2b4d60fc6b566a2",
        ),
        (
            512,
            112,
            "c01d080efd492776a1c43bd23dd99d0a2e626d481e16782e75d54c2503b5dc32bd05f0f1ba33e568b88fd2d970929b719ecbb152f58f130a407c8830604b70ca",
        ),
        (
            512,
            127,
            "828613968b501dc00a97e08c73b118aa8876c26b8aac93df128502ab360f91bab50a51e088769a5c1eff4782ace147dce3642554199876374291f5d921629502",
        ),
        (
            512,
            128,
            "b73d1929aa615934e61a871596b3f3b33359f42b8175602e89f7e06e5f658a243667807ed300314b95cacdd579f3e33abdfbe351909519a846d465c59582f321",
        ),
    ] {
        let expected = hex(digest);
        write!(src,"let a{n}x{count}=sha{n}(long[..{count}]);let b{n}x{count}={expected};if !ct_eq(a{n}x{count}[..],b{n}x{count}[..]){{return 7i32;}}").unwrap();
    }
    src.push_str(r#"var key:[u8;22]@enclave=[11u8;22];let msg=b"Hi There";let info=[240u8,241u8,242u8,243u8,244u8,245u8,246u8,247u8,248u8,249u8];var salt:[u8;13]@enclave=[0u8;13];for i in 0..13{salt[i]=i as u8;}let label=b"key";"#);
    for (n, mac, prk, okm, label) in [
        (
            256,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
            "26abb2752484c9789788630b53539fa7",
        ),
        (
            384,
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
            "704b39990779ce1dc548052c7dc39f303570dd13fb39f7acc564680bef80e8dec70ee9a7e1f3e293ef68eceb072a5ade",
            "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f748b6457763e4f0204fc5",
            "c46a8f54807bb0771d556cae3cd93723",
        ),
    ] {
        let long_key = hex(if n == 256 {
            "59ba1905fc8de5590cdea645f741312c20dbe6eff55bc4c8e66aaa97d3cfe114"
        } else {
            "3472f081784b727a899df1fc12a47997359ccdd46f6c759d48f5c185e2a855dc41450da351b7a086293e382296928d60"
        });
        let size = n / 8;
        let last = hex(if n == 256 {
            "609a698d010f03577a4490c129e10dc5d462b07f824ae560e486630143e5c164"
        } else {
            "d4b7f1949d5e742e4a7d5cdde22cb356c762f424f6042359e3fe24c200ce5e5d90485763b0eb30dab676073f2b4e062c"
        });
        let max = 255 * size;
        let excess = max + 1;
        let (a, b, c, e) = (hex(mac), hex(prk), hex(okm), hex(label));
        write!(src,r"
var p{n}:[u8;{size}]@enclave=[0u8;{size}];var o{n}:[u8;42]@enclave=[0u8;42];
let m{n}={a};let k{n}={b};let t{n}={c};let lab{n}={e};
if !hmac_sha{n}(key[..20],msg[..],inout p{n}[..],d)||!ct_eq_enclave(p{n}[..],m{n}[..],d){{return 3i32;}}
if !hkdf_extract_sha{n}(salt[..],key[..],inout p{n}[..],d)||!ct_eq_enclave(p{n}[..],k{n}[..],d){{return 4i32;}}
if !hkdf_expand_sha{n}(p{n}[..],info[..],inout o{n}[..],d)||!ct_eq_enclave(o{n}[..],t{n}[..],d){{return 5i32;}}
if !hkdf_expand_label_sha{n}(p{n}[..],label[..],abc[..],inout o{n}[..16],d)||!ct_eq_enclave(o{n}[..16],lab{n}[..],d){{return 6i32;}}
var big{n}:[u8;131]@enclave=[170u8;131];let longmac{n}={long_key};
if !hmac_sha{n}(big{n}[..],msg[..],inout p{n}[..],d)||!ct_eq_enclave(p{n}[..],longmac{n}[..],d){{return 8i32;}}
var limit{n}:[u8;{excess}]@enclave=[0u8;{excess}];
if hkdf_expand_sha{n}(p{n}[..],info[..],inout limit{n}[..],d)||!hkdf_expand_sha{n}(p{n}[..],info[..],inout limit{n}[..{max}],d){{return 9i32;}}
let last{n}={last};if !ct_eq_enclave(limit{n}[{max}usize-{size}..{max}],last{n}[..],d){{return 11i32;}}
if hkdf_expand_label_sha{n}(p{n}[..],long[..250],abc[..],inout o{n}[..],d)||hkdf_expand_label_sha{n}(p{n}[..],abc[..],long[..256],inout o{n}[..],d){{return 10i32;}}
secure_zero(inout limit{n}[..]);secure_zero(inout big{n}[..]);secure_zero(inout p{n}[..]);secure_zero(inout o{n}[..]);
").unwrap();
    }
    src.push_str("secure_zero(inout key[..]);secure_zero(inout salt[..]);0i32}");
    run(&src);
}

#[test]
fn records() {
    for (name,key,nonce,aad,plain,cipher,tag) in [
 ("aes128_gcm","00".repeat(16),"00".repeat(12),String::new(),vec![0;16],"0388dace60b6a392f328c2b971b2fe78","ab6e47d42cec13bdf53a67b21257bddf"),
 ("aes256_gcm","00".repeat(32),"00".repeat(12),String::new(),vec![0;16],"cea7403d4d606b6e074ec5d3baf39d18","d0d1c8a799996bf0265b98b5d48ab919"),
 ("aes128_gcm","feffe9928665731c6d6a8f9467308308".into(),"cafebabefacedbaddecaf888".into(),"feedfacedeadbeeffeedfacedeadbeefabaddad2".into(),decode("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"),"42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091","5bc94fbc3221a5db94fae95ae7121a47"),
 ("chacha20_poly1305","808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f".into(),"070000004041424344454647".into(),"50515253c0c1c2c3c4c5c6c7".into(),b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".to_vec(),"d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116","1ae10b594f09e26a7e902ecbd0600691")
 ]{
 let (k,n,l)=(key.len()/2,plain.len(),aad.len()/2);
 let (key,nonce,aad,plain,cipher,tag)=(hex(&key),hex(&nonce),hex(if l==0{"00"}else{&aad}),bytes(&plain),hex(cipher),hex(tag));
 run(&format!(r"
 import std.crypto.aead {{{name}_seal,{name}_open}};import std.crypto.hash {{ct_eq}};
 fn main(sink root:RootCap)->i32{{
 let d=cap_declassify(root);var key:[u8;{k}]@enclave={key};let iv={nonce};var a={aad};let m={plain};let c={cipher};let t={tag};
 var dst=[0u8;{n}];var mac=[0u8;16];var out=[170u8;{n}];
 if !{name}_seal(key[..],iv[..],a[..{l}],m[..],inout dst[..],inout mac[..],d)||!ct_eq(dst[..],c[..]){{return 1i32;}}
 if !ct_eq(mac[..],t[..]){{return 2i32;}}
 for j in 0..3{{
 if j==0usize{{mac[0]=mac[0]^1u8;}}else if j==1usize{{dst[0]=dst[0]^1u8;}}else{{a[0]=a[0]^1u8;}}
 var len={l}usize;if j==2usize && len==0usize{{len=1usize;}}
 if {name}_open(key[..],iv[..],a[..len],dst[..],mac[..],inout out[..],d){{return 3i32;}}
 for i in 0..{n}{{if out[i]!=170u8{{return 4i32;}}}}
 if j==0usize{{mac[0]=mac[0]^1u8;}}else if j==1usize{{dst[0]=dst[0]^1u8;}}else{{a[0]=a[0]^1u8;}}
 }}
 if !{name}_open(key[..],iv[..],a[..{l}],dst[..],mac[..],inout out[..],d)||!ct_eq(out[..],m[..]){{return 5i32;}}
 secure_zero(inout key[..]);0i32}}"));
 }
}
fn openssl(d: &wasi::Temp, args: &str) -> Vec<u8> {
    let o = Command::new("openssl")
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
#[test]
fn signatures() {
    let d = wasi::temp();
    std::fs::write(d.0.join("msg"), b"abc").unwrap();
    for (curve, n, size) in [("prime256v1", 256, 65), ("secp384r1", 384, 97)] {
        openssl(
            &d,
            &format!("ecparam -name {curve} -genkey -noout -out key"),
        );
        let der = openssl(&d, "pkey -in key -pubout -outform DER");
        let pk = bytes(&der[der.len() - size..]);
        let raw = openssl(&d, &format!("dgst -sha{n} -sign key msg"));
        let sig = bytes(&raw);
        let mut trailing = raw.clone();
        trailing.push(0);
        let tail = bytes(&trailing);
        let order = if n == 256 {
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"
        } else {
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"
        };
        let mut invalid = String::new();
        for (idx, value) in ["00", "0001", "80", &format!("00{order}")]
            .iter()
            .enumerate()
        {
            let len = value.len() / 2;
            let r = hex(&format!("30{:02x}02{len:02x}{value}020101", len + 5));
            let s = hex(&format!("30{:02x}02010102{len:02x}{value}", len + 5));
            write!(invalid,"let r{idx}={r};let s{idx}={s};if ecdsa_p{n}_verify_der(pk[..],msg[..],r{idx}[..])||ecdsa_p{n}_verify_der(pk[..],msg[..],s{idx}[..]){{return 6i32;}}").unwrap();
        }
        run(&format!(
            r#"import std.crypto.ecdsa {{ecdsa_p{n}_verify_der}};
 fn main(sink root:RootCap)->i32{{
 var pk={pk};let msg=b"abc";var sig={sig};
 if !ecdsa_p{n}_verify_der(pk[..],msg[..],sig[..]){{return 1i32;}}
 if ecdsa_p{n}_verify_der(pk[..],msg[..2],sig[..]){{return 2i32;}}
 pk[1]=pk[1]^1u8;if ecdsa_p{n}_verify_der(pk[..],msg[..],sig[..]){{return 3i32;}}pk[1]=pk[1]^1u8;
 let tail={tail};if ecdsa_p{n}_verify_der(pk[..],msg[..],tail[..]){{return 5i32;}}
 {invalid}
 sig[4]=0u8;sig[5]=0u8;if ecdsa_p{n}_verify_der(pk[..],msg[..],sig[..]){{return 4i32;}}0i32}}"#
        ));
    }
    for size in [2048, 3072, 4096] {
        openssl(&d, &format!("genrsa -out key {size}"));
        let der = openssl(&d, "rsa -in key -RSAPublicKey_out -outform DER");
        let n = bytes(&der[9..9 + size / 8]);
        let mut src = format!(
            r#"import std.crypto.rsa {{rsa_pss_sha256_verify,rsa_pkcs1_sha256_verify,rsa_pss_sha384_verify,rsa_pkcs1_sha384_verify}};
 fn main(sink root:RootCap)->i32{{let n={n};let e=[1u8,0u8,1u8];let bad=[3u8];let msg=b"abc";"#
        );
        for hash in [256, 384] {
            for (pad, opts) in [
                (
                    "pss",
                    "-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest",
                ),
                ("pkcs1", ""),
            ] {
                let sig = bytes(&openssl(
                    &d,
                    &format!("dgst -sha{hash} -sign key {opts} msg"),
                ));
                if pad == "pss" {
                    let salt = bytes(&openssl(
                        &d,
                        &format!(
                            "dgst -sha{hash} -sign key -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:8 msg"
                        ),
                    ));
                    let other = if hash == 256 { 384 } else { 256 };
                    let mgf = bytes(&openssl(
                        &d,
                        &format!(
                            "dgst -sha{hash} -sign key {opts} -sigopt rsa_mgf1_md:sha{other} msg"
                        ),
                    ));
                    write!(src,"let salt{hash}={salt};let mgf{hash}={mgf};if rsa_pss_sha{hash}_verify(n[..],e[..],msg[..],salt{hash}[..])||rsa_pss_sha{hash}_verify(n[..],e[..],msg[..],mgf{hash}[..]){{return 4i32;}}").unwrap();
                }
                let f = format!("rsa_{pad}_sha{hash}_verify");
                let v = format!("s{pad}{hash}");
                write!(
                    src,
                    r"var {v}={sig};if !{f}(n[..],e[..],msg[..],{v}[..]){{return 1i32;}}
 if {f}(n[..],bad[..],msg[..],{v}[..])||{f}(n[..128],e[..],msg[..],{v}[..128]){{return 2i32;}}
 {v}[4]={v}[4]^1u8;if {f}(n[..],e[..],msg[..],{v}[..]){{return 3i32;}}"
                )
                .unwrap();
            }
        }
        src.push_str("0i32}");
        run(&src);
    }
}
fn certificate(
    d: &wasi::Temp,
    subject: &str,
    issuer: &str,
    algorithm: &str,
    extensions: &str,
) -> Vec<u8> {
    let pss = algorithm == "rsa-pss";
    let algorithm = if pss { "rsa:2048" } else { algorithm };
    let digest = if pss {
        "-sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest"
    } else if algorithm == "ed25519" {
        ""
    } else if algorithm.contains("384") {
        "-sha384"
    } else {
        "-sha256"
    };
    let key = if let Some(curve) = algorithm.strip_prefix("ec:") {
        format!("ec -pkeyopt ec_paramgen_curve:{curve}")
    } else {
        algorithm.to_string()
    };
    openssl(
        d,
        &format!(
            "req -new -newkey {key} -nodes -subj /CN={subject} -keyout {subject}.key -out req"
        ),
    );
    std::fs::write(d.0.join("ext"), extensions).unwrap();
    let ca = if subject == issuer {
        format!("-signkey {subject}.key")
    } else {
        format!("-CA {issuer}.pem -CAkey {issuer}.key")
    };
    openssl(
        d,
        &format!(
            "x509 -req -in req {ca} -set_serial 42 -days 30 {digest} -extfile ext -out {subject}.pem"
        ),
    );
    openssl(d, &format!("x509 -in {subject}.pem -outform DER"))
}
const CA: &str =
    "basicConstraints=critical,CA:true,pathlen:2\nkeyUsage=critical,keyCertSign,cRLSign";
const LEAF: &str = "basicConstraints=critical,CA:false\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:example.org,DNS:*.example.net,IP:127.0.0.1,IP:2001:db8::1";
fn chain_test(root: &[u8], inter: &[u8], leaf: &[u8], valid: bool, extra: bool) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (a, b, c) = (root.len(), inter.len(), leaf.len());
    let data = bytes(&[leaf, inter, root].concat());
    let expected = if valid { "true" } else { "false" };
    let mut src = format!(
        r#"import std.crypto.x509 {{x509_verify_chain}};
 fn check(let buf:Slice[u8],let lens:Slice[usize],let anchors:Slice[u8],let host:Slice[u8],copy ip:bool,copy now:u64)->bool{{
 let pins=[anchors.len];match x509_verify_chain(buf,lens,anchors,pins[..],host,ip,now){{Ok(x)=>x.key.offset>x.spki.offset&&x.key.offset+x.key.len<=lens[0],Err(_)=>false}}
 }}
 fn main(sink root:RootCap)->i32{{
 var data={data};let sizes=[{c}usize,{b}usize,{a}usize];let end={c}usize+{b}usize;let host=b"EXAMPLE.org";let now={now}u64;
 if check(data[..end],sizes[..2],data[end..],host[..],false,now)!={expected}{{return 1i32;}}
 if check(data[..],sizes[..],data[end..],host[..],false,now)!={expected}{{return 2i32;}}
 "#
    );
    if valid {
        src.push_str(r#"let sub=b"www.example.net";let ip=[127u8,0u8,0u8,1u8];var v6=[0u8;16];v6[0]=32u8;v6[1]=1u8;v6[2]=13u8;v6[3]=184u8;v6[15]=1u8;
 if !check(data[..end],sizes[..2],data[end..],sub[..],false,now)||!check(data[..end],sizes[..2],data[end..],ip[..],true,now)||!check(data[..end],sizes[..2],data[end..],v6[..],true,now){return 3i32;}
 "#);
    }
    if extra {
        let serial = leaf.windows(3).position(|v| v == [2, 1, 42]).unwrap() + 2;
        src.push_str(r#"let bad=b"foo.bar.example.net";let wrong=b"other.org";
 if check(data[..end],sizes[..2],data[end..],bad[..],false,now)||check(data[..end],sizes[..2],data[end..],wrong[..],false,now){return 4i32;}
 if check(data[..end],sizes[..2],data[end..],host[..],false,0u64)||check(data[..end],sizes[..2],data[end..],host[..],false,now+3000000u64){return 5i32;}
 if !check(data[..end],sizes[..2],data[..sizes[0]],host[..],false,now){return 6i32;}
 let invalid=[1usize;5];let oversized=[8193usize];let huge=[8192usize,8192usize,8192usize,1usize];
 var large=[0u8;24577];
 if check(data[..0],sizes[..0],data[end..],host[..],false,now)||check(data[..5],invalid[..],data[end..],host[..],false,now)||check(large[..8193],oversized[..],data[end..],host[..],false,now)||check(large[..],huge[..],data[end..],host[..],false,now){return 8i32;}
 let trailing=b"example.org.";if check(data[..end],sizes[..2],data[end..],trailing[..],false,now){return 9i32;}
 "#);
        write!(src, "data[{serial}]=data[{serial}]^1u8;").unwrap();
        src.push_str(
            r"if check(data[..end],sizes[..2],data[end..],host[..],false,now){return 7i32;}
 ",
        );
    }
    src.push_str("0i32}");
    run(&src);
}
#[test]
fn chains() {
    for alg in [
        "ed25519",
        "ec:prime256v1",
        "ec:secp384r1",
        "rsa-pss",
        "rsa:2048",
        "rsa:4096",
    ] {
        let d = wasi::temp();
        let root = certificate(&d, "root", "root", alg, CA);
        let inter = certificate(&d, "issuer", "root", alg, CA);
        let leaf = certificate(&d, "example.org", "issuer", alg, LEAF);
        chain_test(&root, &inter, &leaf, true, alg == "ed25519");
    }
}

#[test]
fn rejected_chains() {
    let d = wasi::temp();
    let alg = "ed25519";
    let root = certificate(&d, "root", "root", alg, CA);
    let inter = certificate(&d, "issuer", "root", alg, CA);
    for ext in [
        "basicConstraints=CA:false".into(),
        format!("{LEAF}\n1.2.3.4=critical,DER:05:00"),
        format!("{LEAF}\nnameConstraints=permitted;DNS:.example.org"),
        LEAF.replace("serverAuth", "clientAuth"),
        LEAF.replace("digitalSignature", "keyEncipherment"),
        LEAF.replace("*.example.net", "a*.example.net"),
    ] {
        let leaf = certificate(&d, "example.org", "issuer", alg, &ext);
        chain_test(&root, &inter, &leaf, false, false);
    }
    let leaf = certificate(
        &d,
        "example.org",
        "issuer",
        alg,
        &format!("{LEAF}\n1.2.3.4=DER:05:00\n1.2.3.5=DER:05:00"),
    );
    let mut mismatch = leaf.clone();
    let outer = mismatch
        .windows(5)
        .rposition(|w| w == [6, 3, 43, 101, 112])
        .unwrap();
    mismatch[outer + 4] = 113;
    chain_test(&root, &inter, &mismatch, false, false);
    // Sign a duplicate extension so a bad signature cannot explain the rejection.
    let mut duplicate = leaf.clone();
    let oid = duplicate
        .windows(5)
        .position(|w| w == [6, 3, 42, 3, 5])
        .unwrap();
    duplicate[oid + 4] = 4;
    let start = 2 + usize::from(duplicate[1] & 127);
    std::fs::write(d.0.join("tbs"), &duplicate[start..outer - 2]).unwrap();
    let signature = openssl(&d, "pkeyutl -sign -inkey issuer.key -rawin -in tbs");
    duplicate[outer + 8..].copy_from_slice(&signature);
    chain_test(&root, &inter, &duplicate, false, false);
    let weak = certificate(
        &d,
        "issuer",
        "root",
        alg,
        "basicConstraints=CA:true\nkeyUsage=keyCertSign",
    );
    let leaf = certificate(&d, "example.org", "issuer", alg, LEAF);
    chain_test(&root, &weak, &leaf, false, false);
    let nonca = certificate(
        &d,
        "issuer",
        "root",
        alg,
        "basicConstraints=critical,CA:false\nkeyUsage=digitalSignature",
    );
    let leaf = certificate(&d, "example.org", "issuer", alg, LEAF);
    chain_test(&root, &nonca, &leaf, false, false);
    let upper = certificate(
        &d,
        "upper",
        "root",
        alg,
        &CA.replace("pathlen:2", "pathlen:0"),
    );
    let lower = certificate(&d, "issuer", "upper", alg, CA);
    let leaf = certificate(&d, "example.org", "issuer", alg, LEAF);
    let data = bytes(&[leaf.as_slice(), &lower, &upper, &root].concat());
    let (leaf_len, lower_len, upper_len, root_len) =
        (leaf.len(), lower.len(), upper.len(), root.len());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    run(&format!(
        r#"import std.crypto.x509 {{x509_verify_chain,X509Error}};
 fn main(sink root:RootCap)->i32{{
 let buf={data};let lens=[{leaf_len}usize,{lower_len}usize,{upper_len}usize,{root_len}usize];let p={leaf_len}usize+{lower_len}usize+{upper_len}usize;let host=b"example.org";
 match x509_verify_chain(buf[..],lens[..],buf[p..],lens[3..],host[..],false,{now}u64){{Err(e)=>match e{{X509Error::Path=>0i32,_=>1i32}},Ok(_)=>2i32}}
 }}"#
    ));
}
#[test]
fn release_hot_paths() {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    d.source(r"
import std.crypto.aead {aes128_gcm_open};
import std.crypto.x25519 {x25519_public_key};
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);var k:[u8;32]@enclave=[0u8;32];var b=[0u8;32];let zero=[0u8;16];
 if !x25519_public_key(k[..],inout b[..],d){return 1i32;}
 var dst=[0u8;16];if aes128_gcm_open(k[..16],zero[..12],zero[..0],zero[..],b[..16],inout dst[..],d){return 2i32;}0i32
}
 ");
    d.run(
        &[
            "build",
            "m.sx",
            "--release",
            "--emit=exe,llvm-ir",
            "--out",
            "out",
            "--no-cache",
        ],
        "",
        None,
    );
    let o = Command::new("objdump")
        .current_dir(&d.0)
        .args(["-d", "out/m"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let asm = String::from_utf8(o.stdout).unwrap();
    let ir = std::fs::read_to_string(d.0.join("out/m.ll")).unwrap();
    inspect_hot_paths(&asm, &ir);
    // Also check x86-64 lowering on the ARM64 macOS runner.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        let o = Command::new("clang")
            .current_dir(&d.0)
            .args([
                "-O3",
                "-target",
                "x86_64-apple-macos13",
                "-c",
                "out/m.ll",
                "-o",
                "out/x86.o",
            ])
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let o = Command::new("objdump")
            .current_dir(&d.0)
            .args(["-dr", "out/x86.o"])
            .output()
            .unwrap();
        assert!(o.status.success());
        inspect_hot_paths(&String::from_utf8(o.stdout).unwrap(), &ir);
    }
}
fn inspect_hot_paths(asm: &str, ir: &str) {
    let body = |name: &str| {
        let label = format!("{name}>:");
        asm.split_once(&label)
            .unwrap_or_else(|| panic!("missing {name}"))
            .1
            .split("\n\n")
            .next()
            .unwrap()
    };
    let eq = body("__silex_ct_eq_bytes");
    let select = body("__silex_ct_select_u64");
    let branches = |text: &str| {
        text.lines()
            .filter(|line| {
                line.split_whitespace().any(|op| {
                    op.starts_with("b.")
                        || op.starts_with("cbz")
                        || op.starts_with("cbnz")
                        || op.starts_with("tbz")
                        || op.starts_with("tbnz")
                        || (op.starts_with('j') && !op.starts_with("jmp"))
                })
            })
            .count()
    };
    assert_eq!(branches(select), 0, "{select}");
    // GHASH is the only two-pointer void function in this fixture.
    let mut products = ir.lines().filter_map(|line| {
        line.strip_prefix("define internal fastcc void @sx.")?
            .split_once("(ptr %arg0, ptr %arg1)")
            .map(|(id, _)| format!("sx.{id}"))
    });
    let gmul = body(&products.next().expect("missing GHASH product"));
    assert!(products.next().is_none());
    assert!(
        !gmul
            .split_whitespace()
            .any(|op| matches!(op, "tbz" | "tbnz" | "cbz" | "cbnz" | "btl" | "jae"))
            && branches(gmul) == 1,
        "{gmul}"
    );
    assert!(gmul.matches("__silex_ct_select_u64").count() >= 2, "{gmul}");
    let calls = asm
        .lines()
        .filter(|l| {
            l.contains("__silex_ct_select_u64")
                && (l.contains("RELOC_BRANCH")
                    || (l.ends_with('>')
                        && (l.contains("call") || l.contains("bl\t") || l.contains("bl "))))
        })
        .count();
    assert!(
        calls >= 2 + gmul.matches("__silex_ct_select_u64").count(),
        "missing X25519 conditional swaps"
    );
    assert!(
        branches(eq) <= 3 && (eq.contains("eor") || eq.contains("xor")) && !eq.contains("memcmp"),
        "{eq}"
    );
    // Identify the bitsliced GF(256) product by its 16-byte result and two plane arrays.

    let product = ir
        .lines()
        .find(|l| {
            l.starts_with("define internal fastcc void @sx.")
                && l.contains("sret([16 x i8]) %arg0, ptr %arg1, ptr %arg2)")
        })
        .unwrap();
    let name = product
        .split_once('@')
        .unwrap()
        .1
        .split_once('(')
        .unwrap()
        .0;
    let gf = body(name);
    assert!(
        gf.contains("and") && (gf.contains("eor") || gf.contains("xor")) && branches(gf) <= 4,
        "{gf}"
    );
}
#[test]
fn custody() {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    for (src, error) in [
        (
            "import std.crypto.x25519 {x25519_public_key};fn f(let a:Slice[u8]@enclave,inout b:MutSlice[u8])->bool{x25519_public_key(a,inout b)}",
            "E0502",
        ),
        (
            "import std.crypto.aead {aes128_gcm_seal};fn f(let a:Slice[u8]@enclave,let b:Slice[u8],inout c:MutSlice[u8],inout t:MutSlice[u8])->bool{aes128_gcm_seal(a,b,b,b,inout c,inout t)}",
            "E0502",
        ),
        (
            "import std.crypto.hash {sha256};fn f(let a:Slice[u8]@enclave)->[u8;32]{sha256(a)}",
            "E0412",
        ),
        (
            "import std.crypto.hkdf {hmac_sha256};fn f(let a:Slice[u8]@enclave,let msg:Slice[u8],inout b:MutSlice[u8],let d:cap Declassify)->bool{hmac_sha256(a,msg,inout b,d)}",
            "E0412",
        ),
    ] {
        d.source(src);
        for mode in ["--dev", "--release"] {
            d.run(
                &["build", "m.sx", mode, "--emit=obj", "--no-cache"],
                "",
                Some(error),
            );
        }
    }
}

#[test]
fn empty_records() {
    for (name, size, tag) in [
        ("aes128_gcm", 16, "58e2fccefa7e3061367f1d57a4e7455a"),
        ("aes256_gcm", 32, "530f8afbc74536b9a963b4f1c4cb738b"),
    ] {
        let t = hex(tag);
        run(&format!(
            r"import std.crypto.aead {{{name}_seal,{name}_open}};import std.crypto.hash {{ct_eq}};
 fn main(sink root:RootCap)->i32{{let d=cap_declassify(root);var k:[u8;{size}]@enclave=[0u8;{size}];let b=[0u8;12];var out=[170u8;1];var tag=[0u8;16];let t={t};
 if !{name}_seal(k[..],b[..],b[..0],b[..0],inout out[..0],inout tag[..],d)||!ct_eq(t[..],tag[..]){{return 1i32;}}
 if !{name}_open(k[..],b[..],b[..0],b[..0],t[..],inout out[..0],d){{return 2i32;}}
 if {name}_open(k[1..],b[..],b[..0],b[..0],t[..],inout out[..0],d)||{name}_open(k[..],b[1..],b[..0],b[..0],t[..],inout out[..0],d)||{name}_open(k[..],b[..],b[..0],b[..0],t[..15],inout out[..0],d)||{name}_open(k[..],b[..],b[..0],b[..0],t[..],inout out[..],d)||out[0]!=170u8{{return 3i32;}}
 secure_zero(inout k[..]);0i32}}"
        ));
    }
}

#[test]
fn der_names() {
    let d = wasi::temp();
    let root = certificate(&d, "root", "root", "ed25519", CA);
    let leaf = certificate(&d, "alpha+OU=bravo", "root", "ed25519", LEAF);
    let i = leaf.windows(5).position(|w| w == b"alpha").unwrap();
    let j = leaf.windows(5).position(|w| w == b"bravo").unwrap();
    assert_eq!(j - i, 14);
    let mut unordered = leaf.clone();
    unordered[i - 9..j + 5].rotate_left(14);
    let mut printable = leaf.clone();
    printable[i - 2] = 19;
    printable[i] = b'@';
    let mut ia5 = leaf.clone();
    ia5[i - 2] = 22;
    ia5[i..i + 2].copy_from_slice(&[195, 169]);
    openssl(
        &d,
        "req -new -newkey ed25519 -nodes -subj / -keyout empty.key -out req",
    );
    openssl(
        &d,
        "x509 -req -in req -CA root.pem -CAkey root.key -set_serial 43 -days 30 -extfile ext -out empty.pem",
    );
    let empty = openssl(&d, "x509 -in empty.pem -outform DER");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut src = format!(
        r#"import std.crypto.x509 {{x509_verify_chain,X509Error}};
 fn main(sink root:RootCap)->i32{{let host=b"example.org";let anchor={};let pins=[{}usize];"#,
        bytes(&root),
        root.len()
    );
    for (idx, (cert, code)) in [
        (unordered, "Der"),
        (printable, "Der"),
        (ia5, "Der"),
        (empty, "Extension"),
    ]
    .into_iter()
    .enumerate()
    {
        write!(src,r"let b{idx}={};let lens{idx}=[{}usize];let ok{idx}=match x509_verify_chain(b{idx}[..],lens{idx}[..],anchor[..],pins[..],host[..],false,{now}u64){{Err(e)=>match e{{X509Error::{code}=>true,_=>false}},Ok(_)=>false}};if !ok{idx}{{return {}i32;}}",bytes(&cert),cert.len(),idx+1).unwrap();
    }
    src.push_str("0i32}");
    run(&src);
}

#[test]
fn length_errors_wipe_outputs() {
    run(r"import std.crypto.hash {ct_is_zero_enclave};
import std.crypto.hkdf {hmac_sha256,hmac_sha384,hkdf_expand_sha256,hkdf_expand_sha384,hkdf_expand_label_sha256,hkdf_expand_label_sha384};
import std.crypto.x25519 {x25519_public_key,x25519_shared_secret};
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);let b=[1u8;32];var k:[u8;32]@enclave=[1u8;32];var out:[u8;31]@enclave=[1u8;31];var pk=[1u8;32];
 if x25519_public_key(k[..31],inout pk[..],d)||pk[31]!=0u8{return 1i32;}
 if x25519_shared_secret(k[..],b[..],inout out[..],d)||!ct_is_zero_enclave(out[..],d){return 2i32;}
 out[30]=1u8;if hmac_sha256(k[..],b[..],inout out[..],d)||!ct_is_zero_enclave(out[..],d){return 3i32;}
 out[0]=1u8;if hkdf_expand_sha384(k[..],b[..],inout out[..],d)||!ct_is_zero_enclave(out[..],d){return 4i32;}
 out[1]=1u8;if hkdf_expand_label_sha256(k[..],b[..0],b[..],inout out[..],d)||!ct_is_zero_enclave(out[..],d){return 5i32;}
 out[2]=1u8;if hmac_sha384(k[..],b[..],inout out[..],d)||!ct_is_zero_enclave(out[..],d){return 6i32;}
 out[3]=1u8;if hkdf_expand_sha256(k[..31],b[..],inout out[..],d)||!ct_is_zero_enclave(out[..],d){return 7i32;}
 out[4]=1u8;if hkdf_expand_label_sha384(k[..],b[..0],b[..],inout out[..],d)||!ct_is_zero_enclave(out[..],d){return 8i32;}
 0i32
}");
}

#[test]
fn cross_signed_anchors() {
    let d = wasi::temp();
    let alg = "ed25519";
    let other = certificate(&d, "other", "other", alg, CA);
    let root = certificate(&d, "root", "root", alg, CA);
    // Reuse the root's CSR and key, but have a different authority sign it.
    let cross = openssl(
        &d,
        "x509 -req -in req -CA other.pem -CAkey other.key -set_serial 43 -days 30 -extfile ext -outform DER",
    );
    let inter = certificate(&d, "inter", "root", alg, CA);
    let leaf = certificate(
        &d,
        "leaf",
        "inter",
        alg,
        &LEAF.replace(
            "DNS:example.org",
            "DNS:example.org,DNS:127.0.0.1,DNS:*.0.0.1",
        ),
    );
    let wrong = certificate(&d, "root", "root", alg, CA);
    let pin = certificate(&d, "pin", "other", alg, "subjectAltName=DNS:pin.org");
    let child = certificate(&d, "child", "pin", alg, LEAF);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut legacy = root.clone();
    let serial = legacy.windows(3).position(|v| v == [2, 1, 42]).unwrap();
    legacy[serial + 2] = 0;
    for pos in [
        legacy
            .windows(5)
            .position(|v| v == [6, 3, 43, 101, 112])
            .unwrap(),
        legacy
            .windows(5)
            .rposition(|v| v == [6, 3, 43, 101, 112])
            .unwrap(),
    ] {
        legacy[pos + 4] = 113;
    }
    run(&format!(
        r#"import std.crypto.x509 {{x509_verify_chain,x509_verify_init,x509_verify_step,X509Step,X509Error}};
fn main(sink root:RootCap)->i32{{
 let chain={};let lens=[{}usize,{}usize,{}usize];let anchors={};let sizes=[{}usize,{}usize,{}usize];let host=b"example.org";let now={now}u64;
 let numeric=b"127.0.0.1";
 let offset=sizes[0]+sizes[1];
 match x509_verify_chain(chain[..],lens[..],anchors[offset..],sizes[2..],host[..],false,now){{Ok(_)=>{{}},Err(_)=>return 8i32}}
 match x509_verify_chain(chain[..],lens[..],anchors[..],sizes[..],host[..],false,now){{Ok(_)=>{{}},Err(_)=>return 1i32}}
 match x509_verify_chain(chain[..],lens[..],anchors[..],sizes[..],numeric[..],false,now){{Ok(_)=>return 2i32,Err(_)=>{{}}}}
 let pin={};let child={};let pl=[pin.len];let cl=[child.len];
 match x509_verify_chain(child[..],cl[..],pin[..],pl[..],host[..],false,now){{Ok(_)=>return 3i32,Err(_)=>{{}}}}
 let legacy={};let ll=[legacy.len];
 match x509_verify_chain(chain[..],lens[..],legacy[..],ll[..],host[..],false,now){{Ok(_)=>{{}},Err(_)=>return 4i32}}
 match x509_verify_chain(legacy[..],ll[..],anchors[..],sizes[..],host[..],false,now){{
 Err(e)=>match e{{X509Error::Der=>{{}},_=>return 9i32}},Ok(_)=>return 10i32
 }}
 var state=x509_verify_init();
 for i in 0..3{{
 match x509_verify_step(inout state,chain[..],lens[..],anchors[..],sizes[..],host[..],false,now){{
 X509Step::Continue=>{{}},X509Step::Verified(key)=>{{if i==2usize&&key.key.offset<lens[0]{{return 0i32;}}return 5i32;}},X509Step::Err(_)=>return 6i32
 }}
 }}
 7i32
}}"#,
        bytes(&[&leaf[..], &inter, &cross].concat()),
        leaf.len(),
        inter.len(),
        cross.len(),
        bytes(&[&other[..], &wrong, &root].concat()),
        other.len(),
        wrong.len(),
        root.len(),
        bytes(&pin),
        bytes(&child),
        bytes(&legacy)
    ));
}
