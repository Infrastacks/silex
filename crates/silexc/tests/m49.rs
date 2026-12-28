#![forbid(unsafe_code)]

use std::{
    collections::BTreeSet,
    fs,
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    process::{Command, Stdio},
};

#[path = "../src/sha256.rs"]
pub mod sha256;

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

#[test]
fn tracked_blob_hygiene() {
    const FIXTURE: &str = "crates/silexc/tests/m24.rs";
    if matches!(root().join(".git").symlink_metadata(), Err(e) if e.kind()==std::io::ErrorKind::NotFound)
    {
        eprintln!("No .git metadata. Skipping tracked blob scan.");
        return;
    }
    let mut seen = false;
    let list = Command::new("git")
        .current_dir(root())
        .args(["ls-files", "-z", "--stage"])
        .output()
        .unwrap();
    assert!(list.status.success() && !list.stdout.is_empty());
    let homes = [["/", "Users", "/"].concat(), ["/", "home", "/"].concat()];
    let github = ['p', 'o', 'u', 's', 'r'].map(|kind| format!("gh{kind}_"));
    let aws = [["AK", "IA"].concat(), ["AS", "IA"].concat()];
    let other = [
        ["github_", "pat_"].concat(),
        ["xox", "b-"].concat(),
        ["sk-", "ant-"].concat(),
    ];
    let begin = ["BE", "GIN "].concat();
    let end = ["PRIVATE", " KEY"].concat();
    // Read the exact indexed objects, even if the working copy has changed.
    let mut git = Command::new("git")
        .current_dir(root())
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = git.stdin.take().unwrap();
    let mut output = BufReader::new(git.stdout.take().unwrap());
    for entry in std::str::from_utf8(&list.stdout)
        .unwrap()
        .split_terminator('\0')
    {
        let (metadata, path) = entry.split_once('\t').unwrap();
        let mut fields = metadata.split_whitespace();
        let oid = fields.nth(1).unwrap();
        assert!(fields.next() == Some("0"), "(stage, {path})");
        writeln!(input, "{oid}").unwrap();
        let mut header = String::new();
        output.read_line(&mut header).unwrap();
        let size = header
            .trim_end()
            .strip_prefix(&format!("{oid} blob "))
            .and_then(|n| n.parse::<usize>().ok())
            .unwrap_or_else(|| panic!("(read, {path})"));
        assert!(size <= 512 * 1024, "(size, {path})");
        // Batch mode appends one LF after the raw blob.
        let mut bytes = vec![0; size + 1];
        output.read_exact(&mut bytes).unwrap();
        assert!(bytes.pop() == Some(b'\n'), "(read, {path})");
        let count: usize = homes
            .iter()
            .map(|h| {
                bytes
                    .windows(h.len())
                    .filter(|w| *w == h.as_bytes())
                    .count()
            })
            .sum();
        seen |= path == FIXTURE;
        assert!(count == usize::from(path == FIXTURE), "(home, {path})");
        let token = |prefix: &String, n: usize, valid: fn(&u8) -> bool| {
            bytes
                .windows(prefix.len() + n)
                .any(|w| w.starts_with(prefix.as_bytes()) && w[prefix.len()..].iter().all(valid))
        };
        let word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
        assert!(
            !github.iter().any(|p| token(p, 20, word)),
            "(github, {path})"
        );
        assert!(
            !aws.iter()
                .any(|p| token(p, 16, |b| b.is_ascii_uppercase() || b.is_ascii_digit())),
            "(aws, {path})"
        );
        assert!(
            !other.iter().any(|p| token(p, 1, word)),
            "(credential, {path})"
        );
        for line in bytes.split(|b| *b == b'\n') {
            if let Some(i) = line
                .windows(begin.len())
                .position(|w| w == begin.as_bytes())
            {
                assert!(
                    !line[i..].windows(end.len()).any(|w| w == end.as_bytes()),
                    "(key, {path})"
                );
            }
        }
    }
    drop(input);
    assert!(seen, "(home, {FIXTURE})");
    assert!(git.wait().unwrap().success());
}

fn members() -> Vec<&'static str> {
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
fn forbid_unsafe_at_each_root() {
    let root_manifest = fs::read_to_string(root().join("Cargo.toml")).unwrap();
    let mut root_section = String::new();
    assert!(
        root_manifest.lines().any(|line| {
            let line = line
                .split('#')
                .next()
                .unwrap()
                .split_whitespace()
                .collect::<String>();
            if line.starts_with('[') {
                root_section = line.clone();
            }
            root_section == "[workspace.lints.rust]" && line == r#"unsafe_code="forbid""#
        }),
        "root Cargo.toml missing [workspace.lints.rust] unsafe_code = \"forbid\""
    );
    let paths = members();
    assert_eq!(paths.len(), 10);
    for member in paths {
        let manifest = fs::read_to_string(root().join(member).join("Cargo.toml")).unwrap();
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
                (section == "[lints]" && line == "workspace=true")
                    || (section.is_empty() && line == "lints.workspace=true")
            }),
            "{member}/Cargo.toml"
        );
        let mut found = false;
        for file in ["src/lib.rs", "src/main.rs"] {
            let path = root().join(member).join(file);
            if path.try_exists().unwrap() {
                found = true;
                assert_eq!(
                    fs::read_to_string(&path).unwrap().lines().next(),
                    Some("#![forbid(unsafe_code)]"),
                    "{member}/{file}"
                );
            }
        }
        assert!(found, "{member}");
    }
}

#[test]
fn external_lock_digest() {
    let mut local: BTreeSet<_> = members()
        .into_iter()
        .map(|m| m.rsplit('/').next().unwrap())
        .collect();
    let mut rows = Vec::new();
    for package in include_str!("../../../Cargo.lock")
        .split("[[package]]")
        .skip(1)
    {
        let field = |key: &str| {
            package
                .lines()
                .filter_map(|line| line.split_once(" = "))
                .find(|(name, _)| *name == key)
                .map(|(_, value)| value.strip_prefix('"').unwrap().strip_suffix('"').unwrap())
        };
        let name = field("name").unwrap();
        let version = field("version").unwrap();
        if local.remove(name) {
            assert_eq!(version, "2.11.1");
            assert!(field("source").is_none() && field("checksum").is_none());
        } else {
            let source = field("source").unwrap();
            let checksum = field("checksum").unwrap();
            assert!(checksum.len() == 64 && checksum.bytes().all(|b| b.is_ascii_hexdigit()));
            rows.push([name, version, source, checksum]);
        }
    }
    assert!(local.is_empty());
    assert_eq!(rows.len(), 44);
    // Lexicographic tuple order, UTF-8, tab-separated fields and one LF per row.
    rows.sort_unstable();
    let mut bytes = Vec::new();
    for row in rows {
        bytes.extend(row.join("\t").bytes());
        bytes.push(b'\n');
    }
    assert_eq!(
        sha256::digest(bytes),
        include_str!("fixtures/cargo_lock_external.sha256").trim()
    );
}

#[test]
fn report_versions() {
    // Use the same standard-library JSON parser as the CI inspection step.
    let status = Command::new("python3").current_dir(root()).args(["-c", r"
import json, subprocess, sys
def report(*args):
    return json.loads(subprocess.check_output([sys.argv[1], *args, 'benchmarks/systems/verified_slice_parser.sx']))
for doc in (report('check', '--no-cache', '--diag=json'), report('inspect', '--json')):
    assert doc['schema_version'] == 1 and doc['compiler_version'] == '2.11.1'
sarif = report('check', '--no-cache', '--diag=sarif')
assert sarif['version'] == '2.1.0'
run, = sarif['runs']
assert run['tool']['driver']['version'] == '2.11.1'
", env!("CARGO_BIN_EXE_silexc")]).status().unwrap();
    assert!(status.success());
}

#[path = "support/ci.rs"]
mod ci;

#[test]
fn ci_contract() {
    let mut workflows = fs::read_dir(root().join(".github/workflows"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect::<Vec<_>>();
    workflows.sort();
    assert_eq!(workflows, ["ci.yml", "release.yml"]);
    let release = include_str!("../../../.github/workflows/release.yml");
    assert_eq!(
        release
            .split_once("\non:\n")
            .unwrap()
            .1
            .split_once("\npermissions:")
            .unwrap()
            .0
            .trim(),
        "push:\n    tags:\n      - 'v*.*.*'\n  workflow_dispatch:"
    );
    assert_eq!(release.matches("\non:").count(), 1);
    ci::check_security(release, true);
    let (build, sign) = release.split_once("\n  sign:\n").unwrap();
    assert!(
        build.contains("\n  test:\n")
            && build.contains("\n  build:\n")
            && !build.contains("secrets")
    );
    assert!(build.contains("scripts/package-release.sh"));
    assert!(build.contains("refs/tags/v$version"));
    assert!(sign.starts_with("    needs: [test, build]\n    if: startsWith(github.ref, 'refs/tags/v')\n    environment: release\n"));
    assert!(!sign.contains("cargo ") && !sign.contains("actions/checkout"));
    for required in [
        "actions/download-artifact@",
        "SILEX_ED25519_KEY:?",
        "SILEX_ED25519_PUB:?",
        "ssh-keygen -Y sign",
        "ssh-keygen -Y verify",
    ] {
        assert!(sign.contains(required), "{required}");
    }
    let ci = include_str!("../../../.github/workflows/ci.yml");
    let triggers = ci
        .lines()
        .filter(|l| {
            l.split_once(':')
                .is_some_and(|(key, _)| key.trim_end().trim_matches(['\'', '"']) == "on")
        })
        .collect::<Vec<_>>();
    assert_eq!(triggers, ["on:"]);
    assert_eq!(
        ci.split_once("\non:\n")
            .unwrap()
            .1
            .split_once("\npermissions:")
            .unwrap()
            .0
            .trim(),
        "push:\n    branches:\n      - main\n      - dev\n  pull_request:\n  workflow_dispatch:"
    );
    ci::check(ci);
    for workflow in [ci, release] {
        let test_lines: Vec<_> = workflow
            .lines()
            .filter(|line| line.contains("cargo test ") && line.contains("--test m119_v211_fuzz_gate"))
            .collect();
        assert!(!test_lines.is_empty());
        for line in test_lines {
            assert!(
                line.split_whitespace()
                    .collect::<Vec<_>>()
                    .windows(2)
                    .any(|args| args == ["--test", "m119b_f031_budget"]),
                "missing m119b_f031_budget in: {line}"
            );
        }
    }
    for expected in [
        r#"doc["compiler_version"] == "2.11.1""#,
        r#"run["tool"]["driver"]["version"] == "2.11.1""#,
    ] {
        assert!(ci.contains(expected), "{expected}");
    }
    for (job, required) in [
        ("wasm-strict-validation", &[44, 48][..]),
        (
            "native-macho",
            &[
                42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 56, 57, 58, 60, 61, 62, 63, 64, 65, 66,
            ][..],
        ),
    ] {
        let body = ci.split_once(&format!("\n  {job}:\n")).unwrap().1;
        let tests = body
            .lines()
            .take_while(|line| line.is_empty() || line.starts_with("    "))
            .find(|line| line.contains("cargo test "))
            .unwrap()
            .split_whitespace()
            .collect::<Vec<_>>();
        for m in required {
            assert!(
                tests.windows(2).any(|w| w == ["--test", &format!("m{m}")]),
                "{job} m{m}"
            );
        }
    }
}
