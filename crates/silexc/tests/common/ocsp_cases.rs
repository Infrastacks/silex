type Bytes = Vec<u8>;

fn ssl(d: &wasi::Temp, args: &str) -> Bytes {
    static OPENSSL: std::sync::OnceLock<&str> = std::sync::OnceLock::new();
    let bin = OPENSSL.get_or_init(|| {
        let path = [
            "/opt/homebrew/opt/openssl@3.5/bin/openssl",
            "/opt/homebrew/opt/openssl@3/bin/openssl",
        ]
        .into_iter()
        .find(|path| std::path::Path::new(path).is_file())
        .unwrap_or("openssl");
        let version = Command::new(path).arg("version").output().unwrap();
        assert!(
            version.status.success() && version.stdout.starts_with(b"OpenSSL 3.5."),
            "{path}: {version:?}"
        );
        path
    });
    let out = Command::new(bin)
        .current_dir(&d.0)
        .args(args.split_whitespace())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}
fn literal(bytes: &[u8]) -> String {
    let mut s = String::from("b\"");
    for byte in bytes {
        write!(s, "\\x{byte:02x}").unwrap();
    }
    s.push('"');
    s
}

const CA: &str =
    "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature,keyCertSign,cRLSign";
const LEAF: &str = "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nsubjectAltName=DNS:example.org\ncrlDistributionPoints=URI:http://example.org/crl";
const RESP: &str = "basicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=OCSPSigning\nnoCheck=ignored";

fn issue(d: &wasi::Temp, name: &str, issuer: &str, extensions: &str, options: &str) -> Bytes {
    let serial = match name {
        "leaf" => "0x12",
        "res" => "0x13",
        _ => "0x14",
    };
    fs::write(d.0.join("ext"), extensions).unwrap();
    ssl(
        d,
        &format!(
            "x509 -req -in {name}.csr -CA {issuer}.pem -CAkey {issuer}.key -set_serial {serial} -extfile ext {options} -out {name}.pem"
        ),
    );
    ssl(d, &format!("x509 -in {name}.pem -outform DER"))
}
fn fixtures(d: &wasi::Temp, algorithm: &str, md: &str) -> (Bytes, Bytes, Bytes) {
    ssl(
        d,
        "req -new -x509 -newkey ed25519 -nodes -subj /CN=root -keyout root.key -out root.pem -days 3650 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign",
    );
    for (name, key) in [("ca", algorithm), ("leaf", "ed25519"), ("res", algorithm)] {
        ssl(
            d,
            &format!(
                "req -new -newkey {key} -nodes -subj /CN={name} -keyout {name}.key -out {name}.csr"
            ),
        );
    }
    let ca = issue(d, "ca", "root", CA, "-days 3650");
    let leaf = issue(d, "leaf", "ca", LEAF, &format!("-days 3650 {md}"));
    let res = issue(d, "res", "ca", RESP, &format!("-days 3650 {md}"));
    (leaf, ca, res)
}

fn response(d: &wasi::Temp, signer: &str, request: &str, options: &str, status: &str) -> Bytes {
    let row = match status {
        "good" => "V\t490101000000Z\t\t12\tunknown\t/CN=leaf\n",
        "revoked" => "R\t490101000000Z\t240101000000Z\t12\tunknown\t/CN=leaf\n",
        "reason" => "R\t490101000000Z\t240101000000Z,keyCompromise\t12\tunknown\t/CN=leaf\n",
        "unknown" => "V\t490101000000Z\t\t13\tunknown\t/CN=other\n",
        _ => panic!(),
    };
    fs::write(d.0.join("index"), row).unwrap();
    ssl(
        d,
        &format!(
            "ocsp -no_nonce -issuer ca.pem {request} -index index -CA ca.pem -rsigner {signer}.pem -rkey {signer}.key {options} -respout reply"
        ),
    );
    fs::read(d.0.join("reply")).unwrap()
}
