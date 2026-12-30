#![forbid(unsafe_code)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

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
                "m51-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_silexc"));
        c.current_dir(&self.0).env("SILEX_CACHE_DIR", "");
        c
    }
}

fn extract_sx_blocks(markdown: &str) -> Vec<(String, String)> {
    let mut blocks = Vec::new();
    let mut lines = markdown.lines();
    while let Some(line) = lines.next() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("```sx")
            && (rest.is_empty() || rest.starts_with(','))
        {
            let tag = rest.trim().to_owned();
            let mut body = String::new();
            for inner in lines.by_ref() {
                if inner.trim_start().starts_with("```") {
                    break;
                }
                body.push_str(inner);
                body.push('\n');
            }
            blocks.push((tag, body));
        }
    }
    blocks
}

#[test]
fn doc_sx_blocks_compile() {
    let docs = [
        "README.md",
        "docs/GETTING_STARTED.md",
        "docs/LANGUAGE_GUIDE.md",
    ];
    let case = Case::new();
    let mut checked = 0usize;
    for rel in docs {
        let content = fs::read_to_string(root().join(rel)).unwrap();
        for (idx, (tag, code)) in extract_sx_blocks(&content).into_iter().enumerate() {
            let mut cmd = case.cmd();
            cmd.args(["check", "--no-cache"]);
            let (expect_pass, target_path) = match tag.as_str() {
                "" => {
                    let file = case.0.join(format!("doc_{idx}.sx"));
                    fs::write(&file, &code).unwrap();
                    (true, file)
                }
                ",strict-read" | ",tdx-mmio" | ",snp-mmio" | ",snp-request" => {
                    let pkg = case.0.join(format!("native_{checked}_{idx}"));
                    fs::create_dir_all(&pkg).unwrap();
                    let grant = if tag == ",strict-read" {
                        r#"Fs[ReadOnly, Root(\"/keys\")]"#
                    } else {
                        cmd.args(["--target", "x86_64-unknown-none-elf", "--freestanding"]);
                        if tag == ",snp-request" {
                            r#"Unsafe", "Declassify"#
                        } else {
                            "Unsafe"
                        }
                    };
                    fs::write(
                        pkg.join("silex.toml"),
                        format!("[package]\nname=\"example\"\nversion=\"1.0.0\"\n[policy]\ncapabilities=[\"{grant}\"]\n"),
                    ).unwrap();
                    fs::write(pkg.join("main.sx"), &code).unwrap();
                    (true, pkg)
                }
                ",wasi" => {
                    let pkg = case.0.join(format!("wasi_{checked}_{idx}"));
                    fs::create_dir_all(&pkg).unwrap();
                    fs::write(
                        pkg.join("silex.toml"),
                        "[package]\nname = \"doc_wasi\"\nversion = \"1.0.0\"\n\n[policy]\ncapabilities = [\"Clock\", \"Rng\", \"Fs[ReadOnly, Root(\\\"/in\\\")]\", \"Fs[ReadWrite, Root(\\\"/out\\\")]\"]\n",
                    )
                    .unwrap();
                    fs::write(pkg.join("main.sx"), &code).unwrap();
                    cmd.args(["--target", "wasm32-wasip1"]);
                    (true, pkg)
                }
                ",freestanding" => {
                    let file = case.0.join(format!("doc_{idx}.sx"));
                    fs::write(&file, &code).unwrap();
                    cmd.arg("--freestanding");
                    (true, file)
                }
                ",compile_fail" => {
                    let file = case.0.join(format!("doc_{idx}.sx"));
                    fs::write(&file, &code).unwrap();
                    (false, file)
                }
                ",ignore" => continue,
                other => panic!("unsupported sx fence tag `{other}` in {rel} block {idx}"),
            };
            cmd.arg(&target_path);
            let out = cmd.output().unwrap();
            assert_eq!(
                out.status.success(),
                expect_pass,
                "{rel} block {idx} (tag `{tag}`) unexpected result:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            checked += 1;
        }
    }
    assert!(
        checked >= 10,
        "expected at least 10 checked sx blocks, got {checked}"
    );
}

#[test]
fn all_error_codes_documented() {
    let doc = fs::read_to_string(root().join("docs/CLI_AND_DIAGNOSTICS.md")).unwrap();
    let mut missing = Vec::new();
    for code in silex_diag::ErrorCode::ALL {
        let name = code.as_str();
        if !doc.contains(name) {
            missing.push(name);
        }
    }
    assert!(
        missing.is_empty(),
        "undocumented ErrorCode variants in docs/CLI_AND_DIAGNOSTICS.md: {missing:?}"
    );
}

fn is_forbidden_internal_doc(target: &str) -> bool {
    let name = Path::new(target)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(target);
    if matches!(
        name,
        "OSS_RELEASE_CHECKLIST.md" | "RELEASE_CANDIDATE_EVIDENCE.md" | "OSS_RELEASE_RUNBOOK.md"
    ) {
        return true;
    }
    name.starts_with("PHASE") && name.ends_with("_PLAN.md")
}

fn strip_inline_code(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_code = false;
    for c in line.chars() {
        if c == '`' {
            in_code = !in_code;
        } else if !in_code {
            out.push(c);
        }
    }
    out
}

fn extract_markdown_links(markdown: &str) -> Vec<String> {
    let mut links = Vec::new();
    let mut in_fence = false;
    for line in markdown.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let cleaned = strip_inline_code(line);
        let mut rest = cleaned.as_str();
        while let Some(open) = rest.find("](") {
            let after = &rest[open + 2..];
            if let Some(close) = after.find(')') {
                let raw = after[..close].trim();
                let target = raw.split_whitespace().next().unwrap_or("");
                if !target.is_empty() {
                    links.push(target.to_owned());
                }
                rest = &after[close + 1..];
            } else {
                break;
            }
        }
    }
    links
}

#[test]
fn public_markdown_links_resolve() {
    let public_docs = [
        "README.md",
        "CHANGELOG.md",
        "SECURITY.md",
        "CONTRIBUTING.md",
        "docs/GETTING_STARTED.md",
        "docs/LANGUAGE_GUIDE.md",
        "docs/CLI_AND_DIAGNOSTICS.md",
        "docs/SECURITY_ARCHITECTURE.md",
        "docs/SPEC.md",
        "docs/BENCHMARKS.md",
    ];
    for rel in public_docs {
        let path = root().join(rel);
        let parent = path.parent().unwrap();
        let content = fs::read_to_string(&path).unwrap();
        for link in extract_markdown_links(&content) {
            if link.starts_with("http://")
                || link.starts_with("https://")
                || link.starts_with("mailto:")
                || link.starts_with('#')
            {
                continue;
            }
            let file_part = link.split('#').next().unwrap_or("");
            if file_part.is_empty() {
                continue;
            }
            assert!(
                !is_forbidden_internal_doc(file_part),
                "{rel} links to internal-only document `{file_part}`"
            );
            let resolved = parent.join(file_part);
            assert!(
                resolved.exists(),
                "{rel} has broken relative link `{file_part}` (resolved: {})",
                resolved.display()
            );
        }
    }
}

fn workspace_members() -> Vec<&'static str> {
    include_str!("../../../Cargo.toml")
        .split_once("members = [")
        .unwrap()
        .1
        .split_once(']')
        .unwrap()
        .0
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.strip_prefix('"').unwrap().strip_suffix('"').unwrap())
        .collect()
}

#[test]
fn workspace_crate_metadata_complete() {
    let root_toml = fs::read_to_string(root().join("Cargo.toml")).unwrap();
    for needle in [
        r#"rust-version = "1.96""#,
        r#"homepage = "https://github.com/Infrastacks/silex""#,
        r#"repository = "https://github.com/Infrastacks/silex""#,
        r#"license = "Apache-2.0 OR MIT""#,
        "keywords = [",
        "categories = [",
    ] {
        assert!(
            root_toml.contains(needle),
            "root Cargo.toml missing `{needle}`"
        );
    }

    let members = workspace_members();
    assert_eq!(members.len(), 10);
    for member in members {
        let path = root().join(member).join("Cargo.toml");
        let manifest = fs::read_to_string(&path).unwrap();
        for needle in [
            "description = \"",
            "version.workspace = true",
            "edition.workspace = true",
            "rust-version.workspace = true",
            "license.workspace = true",
            "homepage.workspace = true",
            "repository.workspace = true",
            "keywords.workspace = true",
            "categories.workspace = true",
            "publish = false",
        ] {
            assert!(
                manifest.contains(needle),
                "{member}/Cargo.toml missing `{needle}`"
            );
        }
        let mut section = String::new();
        assert!(
            manifest.lines().any(|line| {
                let line = line
                    .split('#')
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .collect::<String>();
                if line.starts_with('[') {
                    section = line.clone();
                }
                section == "[lints]" && line == "workspace=true"
            }),
            "{member}/Cargo.toml missing [lints] workspace = true"
        );
    }
}
