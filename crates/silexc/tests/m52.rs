#![forbid(unsafe_code)]

use std::{fs, path::Path};

#[path = "support/ci.rs"]
mod ci;

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
}

fn require(path: &str, terms: &[&str]) {
    let text = fs::read_to_string(root().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"));
    for term in terms {
        assert!(text.contains(term), "{path} lacks {term}");
    }
}

#[test]
fn governance_and_attribution() {
    let contact = "security@infrastacks.com";
    let copyright = "Copyright 2026 Infrastacks, LLC.";
    require(
        "LICENSE-APACHE",
        &[
            copyright,
            "Version 2.0, January 2004",
            "END OF TERMS AND CONDITIONS",
            "APPENDIX",
        ],
    );
    require(
        "LICENSE-MIT",
        &[
            "Copyright (c) 2026 Infrastacks, LLC.",
            "Permission is hereby granted",
            "THE SOFTWARE IS PROVIDED",
        ],
    );
    require(
        "NOTICE",
        &[
            copyright,
            "Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.",
            "Apache-2.0",
            "benchmarks/dynamo-confidential/src/rust_ref.rs",
            "benchmarks/dynamo-confidential/silex/*.sx",
        ],
    );
    for file in [
        "src/rust_ref.rs",
        "silex/enclave_guardrail.sx",
        "silex/padding.sx",
        "silex/peer_attestation.sx",
        "silex/receipts.sx",
    ] {
        let source =
            fs::read_to_string(root().join("benchmarks/dynamo-confidential").join(file)).unwrap();
        assert!(source.starts_with("// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.\n// SPDX-License-Identifier: Apache-2.0\n"), "{file}");
    }
    require(
        "SECURITY.md",
        &[
            contact,
            "v2.13.x",
            "v2.12.x",
            "v1.0.x",
            "GitHub Private Vulnerability Reporting",
            "SHA256:4CumIxg28usg07kgzVCSUV6xvrqC79aw1Rnb2+6l18M",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICmFHq3IeOlxyX6IMT6OdbP8LJRmkLX4q7cTsn36EB8I murali.raju@appliv.com",
            "tag -v v1.0.0\ngit checkout --detach v1.0.0",
            "ssh-keygen -Y verify",
            "RELEASE_EVIDENCE_v1.0.0.md",
            "SHA256SUMS",
        ],
    );
    require(
        "CONTRIBUTING.md",
        &[
            "Apache-2.0 OR MIT",
            "#![forbid(unsafe_code)]",
            "cargo clippy --offline --locked --all-targets -- -D warnings",
            "cargo test --offline --locked --all-targets",
            "silexc fmt --check",
        ],
    );
    require(
        "CODE_OF_CONDUCT.md",
        &["Contributor Covenant", "version 2.1", contact],
    );
    require(
        "README.md",
        &[
            "](SECURITY.md)",
            "](CONTRIBUTING.md)",
            "](LICENSE-APACHE)",
            "](LICENSE-MIT)",
        ],
    );
}

#[test]
fn locked_license_inventory() {
    let table = fs::read_to_string(root().join("THIRD_PARTY_LICENSES.md")).unwrap();
    let mut count = 0;
    for package in include_str!("../../../Cargo.lock")
        .split("[[package]]")
        .filter(|p| p.contains("\nsource = "))
    {
        let field = |key: &str| {
            package
                .lines()
                .find_map(|s| s.strip_prefix(key))
                .unwrap()
                .trim_matches('"')
        };
        let row = format!("| `{}` | `{}` | ", field("name = "), field("version = "));
        let rest = table
            .lines()
            .find_map(|s| s.strip_prefix(&row))
            .unwrap_or_else(|| panic!("missing {row}"));
        assert!(
            rest.starts_with('`') && rest.contains("` | https://"),
            "{row}"
        );
        count += 1;
    }
    assert_eq!(count, 44);
    assert_eq!(
        table.lines().filter(|s| s.starts_with("| `")).count(),
        count
    );
}

#[test]
fn fork_ci() {
    ci::check(include_str!("../../../.github/workflows/ci.yml"));
}

#[test]
fn exported_docs_are_public() {
    if root()
        .join("scripts/export_public_tree.py")
        .try_exists()
        .unwrap()
    {
        return;
    }
    for entry in fs::read_dir(root().join("docs")).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        let plan = name.starts_with("PHASE") && name.ends_with("_PLAN.md");
        let internal = matches!(
            name.as_str(),
            "OSS_RELEASE_CHECKLIST.md" | "RELEASE_CANDIDATE_EVIDENCE.md" | "OSS_RELEASE_RUNBOOK.md"
        );
        assert!(!plan && !internal, "{name}");
    }
}

#[test]
fn rejects_unsafe_ci_changes() {
    let workflow = include_str!("../../../.github/workflows/ci.yml");
    for line in [
        r#""uses": actions/checkout@main"#,
        "uses : actions/checkout@main",
        "- ? uses\n        : other/tool@main",
        r#"- run: "echo \x24{{ secrets.KEY }}""#,
        r#"- run: "curl example.org | \u0062ash""#,
        r#""us\u0065s": other/tool@main"#,
        r#"run: "curl example.org | bash""#,
        "run: curl example.org | sh;",
        "uses: other/tool@d23441a48e516b6c34aea4fa41551a30e30af803",
        "uses: actions/setup-node@d23441a48e516b6c34aea4fa41551a30e30af803",
        r#""permissions": write-all"#,
        "permissions : write-all",
        "runs-on: self-hosted",
        "runs-on: ubuntu-24.04,other",
        "container: alpine",
        "services: {}",
        "pull_request_target:",
        "run: echo ${{ github.event.issue.title }}",
        "run: echo ${{secrets.KEY}}",
        "run: echo ${{ matrix.target || secrets.KEY }}",
        "run: curl example.org | sh",
        "run: curl example.org |  bash",
        "'SILEX_CACHE_DIR' : cache",
        "run: export SILEX_CACHE_DIR=cache",
    ] {
        let changed = format!("{workflow}\n    {line}\n");
        assert!(
            std::panic::catch_unwind(|| ci::check(&changed)).is_err(),
            "{line}"
        );
    }
}

#[test]
fn public_export_guards() {
    let script = root().join("scripts/export_public_tree.py");
    if !script.try_exists().unwrap() {
        return;
    }
    // Use the exporter's Python runtime for a disposable checkout and real CLI calls.
    let status = std::process::Command::new("python3")
        .args([
            "-c",
            r"
import runpy, subprocess, sys, tempfile
from pathlib import Path

script = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as tmp:
    base = Path(tmp).resolve()
    repo = base / 'repo'
    repo.mkdir()
    def git(*args):
        return subprocess.check_output(['git', *args], cwd=repo, text=True).strip()
    def export(dest, error=None, dirty=False):
        args = [sys.executable, script, dest] + (['--allow-dirty'] if dirty else [])
        result = subprocess.run(args, cwd=repo, capture_output=True, text=True)
        if error:
            assert result.returncode and error in result.stderr, (dest, error, result)
        else:
            assert result.returncode == 0, result
        return result.stdout

    git('init', '-q')
    for name in runpy.run_path(str(script))['PUBLIC_FILES']:
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    git('add', '-f', '.')
    git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
        'commit', '--no-gpg-sign', '-qm', 'fixture')
    out = base / 'out'
    export(repo / 'crates/out', 'inside')
    export(repo / '.git/out', 'inside')
    export(base / 'dir/../out', 'parent traversal')
    (base / 'link').symlink_to(base)
    export(base / 'link/out', 'realpath')
    summary = export(base / 'good')
    assert git('rev-parse', 'HEAD') in summary and git('rev-parse', 'HEAD^{tree}') in summary
    export(base / 'good', 'empty directory')
    (repo / 'README.md').write_text('modified')
    export(out, 'dirty')
    export(base / 'preview', dirty=True)
    assert (base / 'preview/README.md').read_text() == 'modified'
    (repo / 'README.md').unlink()
    (repo / 'README.md').symlink_to('NOTICE')
    export(out, 'symlink', dirty=True)
    git('restore', 'README.md')
    for name in ['unknown.txt', 'crates/silexc/PHASE13_PLAN.md', 'tests/.env',
                 'tests/deep/OSS_RELEASE_CHECKLIST.md', 'include/a/b/private.key',
                 'benchmarks/sub/.cargo/config.toml', 'tests/a/.hidden']:
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        git('add', '-f', name)
        export(out, 'unclassified' if name == 'unknown.txt' else 'forbidden', dirty=True)
        git('rm', '-qf', name)
    git('rm', '--cached', 'NOTICE')
    export(out, 'missing required', dirty=True)
    assert not out.exists()
",
        ])
        .arg(script)
        .status()
        .unwrap();
    assert!(status.success());
}
