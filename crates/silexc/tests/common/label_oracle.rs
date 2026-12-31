fn hex_bytes(bytes: &[u8]) -> String {
    let mut hex = String::new();
    for b in bytes {
        write!(hex, "{b:02x}").unwrap();
    }
    hex
}

fn label_oracle(n: usize, h: usize, label: &[u8], ctx: &[u8], size: usize) -> Vec<u8> {
    let mut info = u16::try_from(size).unwrap().to_be_bytes().to_vec();
    info.push(6 + u8::try_from(label.len()).unwrap());
    info.extend(b"tls13 ");
    info.extend(label);
    info.push(u8::try_from(ctx.len()).unwrap());
    info.extend(ctx);
    let result = Command::new(openssl_bin())
        .args([
            "kdf",
            "-binary",
            "-keylen",
            &size.to_string(),
            "-kdfopt",
            &format!("digest:SHA{n}"),
            "-kdfopt",
            "mode:EXPAND_ONLY",
            "-kdfopt",
            &format!("hexkey:{}", "0b".repeat(h)),
            "-kdfopt",
            &format!("hexinfo:{}", hex_bytes(&info)),
            "HKDF",
        ])
        .output()
        .unwrap();
    assert!(result.status.success() && result.stdout.len() == size);
    result.stdout
}
