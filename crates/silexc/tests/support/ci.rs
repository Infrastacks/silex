pub fn check(ci: &str) {
    let env = ci
        .split_once("\nenv:\n")
        .unwrap()
        .1
        .split_once("\njobs:")
        .unwrap()
        .0;
    assert!(env.lines().any(|line| line == "  SILEX_CACHE_DIR: \"\""));
    assert_eq!(ci.matches("SILEX_CACHE_DIR").count(), 1);
    assert!(!ci.contains("pull_request_target") && !ci.contains("macos-latest"));
    assert!(ci.contains("\n  native-macho:\n    runs-on: macos-15\n"));
    // The action pin covers the installer. Verify the runtime separately.
    let mut remaining = ci;
    for step in [
        "https://nodejs.org/dist/v22.16.0/node-v22.16.0-linux-x64.tar.xz",
        "f4cb75bb036f0d0eddf6b79d9596df1aaab9ddccd6a20bf489be5abe9467e84e  node.tar.xz' | sha256sum -c -",
        "tar -xJf node.tar.xz",
        r#"echo "$node_dir/bin" >> "$GITHUB_PATH""#,
        "uses: actions/setup-node@",
        "package-manager-cache: false",
    ] {
        remaining = remaining
            .split_once(step)
            .unwrap_or_else(|| panic!("missing {step}"))
            .1;
    }
    assert!(!ci.contains("node-version:") && !ci.contains("node-version-file:"));
    check_security(ci, false);
}

pub fn check_security(ci: &str, release: bool) {
    assert!(ci.contains("\npermissions:\n  contents: read\n\nenv:\n"));
    let mut checkouts = 0;
    let mut permissions = 0;
    let mut credentials = 0;
    let lines: Vec<_> = ci.lines().collect();
    for (index, &line) in lines.iter().enumerate() {
        // Keep this source-level check to simple keys and literal strings.
        for entry in line.split(['{', ',']) {
            let entry = entry.trim_start();
            let key = entry.strip_prefix("- ").unwrap_or(entry).trim_start();
            assert!(!key.starts_with('?'), "{line}");
        }
        for escape in [r"\x", r"\u", r"\U"] {
            assert!(!line.contains(escape), "{line}");
        }
        for expr in line.split("${{").skip(1) {
            let field = expr.split_once("}}").unwrap().0.trim();
            if release
                && matches!(
                    field,
                    "secrets.SILEX_ED25519_KEY" | "secrets.SILEX_ED25519_PUB"
                )
            {
                continue;
            }
            let field = field.strip_prefix("matrix.").unwrap();
            assert!(
                !field.is_empty()
                    && field
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')),
                "{line}"
            );
        }
        for pipe in line.split('|').skip(1) {
            let command = pipe
                .trim_start()
                .trim_start_matches(['\'', '"'])
                .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-' | '/'))
                .next()
                .unwrap();
            assert!(
                !matches!(command.rsplit('/').next(), Some("sh" | "bash")),
                "{line}"
            );
        }
        // Include sequence entries and keys in inline mappings.
        for (colon, _) in line.match_indices(':') {
            let entry = line[..colon].rsplit(['{', ',']).next().unwrap().trim();
            let raw_key = entry.strip_prefix("- ").unwrap_or(entry).trim();
            // This workflow has no need for YAML escape sequences in keys.
            assert!(
                !raw_key.starts_with('"') || !raw_key.contains('\\'),
                "{line}"
            );
            let key = raw_key.trim_matches(['\'', '"']);
            let value = &line[colon + 1..];
            let value = value.split_once(" #").map_or(value, |(v, _)| v).trim();
            if let Some(quoted) = value.strip_prefix('"') {
                assert!(!value.contains('\\') && quoted.contains('"'), "{line}");
            }
            match key {
                "permissions" => permissions += 1,
                "persist-credentials" => credentials += 1,
                "container" | "services" | "node-version" | "node-version-file" => panic!("{line}"),
                "runs-on" if release && value == "${{ matrix.os }}" => (),
                "os" if release => assert!(matches!(value, "ubuntu-24.04" | "macos-15"), "{line}"),
                "runs-on" => assert!(matches!(value, "ubuntu-24.04" | "macos-15"), "{line}"),
                "uses" => match value {
                    "actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803" => {
                        checkouts += 1;
                        assert_eq!(lines[index + 1], "        with:");
                        assert_eq!(lines[index + 2], "          persist-credentials: false");
                    }
                    "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02"
                    | "actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093"
                        if release => {}
                    "actions/setup-node@249970729cb0ef3589644e2896645e5dc5ba9c38" if !release => (),
                    _ => panic!("{line}"),
                },
                _ => (),
            }
        }
        if line.contains("silexc check ")
            || line.contains("silexc build ")
            || line.contains("flags=(build ")
            || line.contains("report(\"check\"")
        {
            assert!(line.contains("--no-cache"), "{line}");
        }
    }
    assert!(checkouts > 0);
    assert_eq!(credentials, checkouts);
    assert_eq!(permissions, 1);
}
