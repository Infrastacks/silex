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
            assert_eq!(version, "2.17.0");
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
fn diagnostic_code_count() {
    // A new code needs an explicit change here as well as in the public list.
    let codes = silex_diag::ErrorCode::ALL;
    let unique: BTreeSet<_> = codes.iter().map(|code| code.as_str()).collect();
    let (errors, warnings): (Vec<&str>, Vec<&str>) =
        unique.into_iter().partition(|name| name.starts_with('E'));
    assert_eq!((errors.len(), warnings.len()), (109, 2));
    assert_eq!(
        warnings,
        ["W0601_LARGE_HOST_STACK", "W0701_VACUOUS_REQUIRES"]
    );
    assert_eq!(codes.len(), 111);
    assert_eq!(codes.iter().filter(|code| code.is_warning()).count(), 2);
}

#[test]
fn report_versions() {
    // Use the same standard-library JSON parser as the CI inspection step.
    let status = Command::new("python3").current_dir(root()).args(["-c", r"
import json, subprocess, sys
def report(*args):
    return json.loads(subprocess.check_output([sys.argv[1], *args, 'benchmarks/systems/verified_slice_parser.sx']))
for doc in (report('check', '--no-cache', '--diag=json'), report('inspect', '--json')):
    assert doc['schema_version'] == 1 and doc['compiler_version'] == '2.17.0'
sarif = report('check', '--no-cache', '--diag=sarif')
assert sarif['version'] == '2.1.0'
run, = sarif['runs']
assert run['tool']['driver']['version'] == '2.17.0'
", env!("CARGO_BIN_EXE_silexc")]).status().unwrap();
    assert!(status.success());
}

#[path = "support/ci.rs"]
mod ci;

/// The lines of one job, without its name.
fn job<'a>(workflow: &'a str, name: &str) -> Vec<&'a str> {
    workflow
        .split_once(&format!("\n  {name}:\n"))
        .unwrap_or_else(|| panic!("no job {name}"))
        .1
        .lines()
        .take_while(|line| line.is_empty() || line.starts_with("    "))
        .collect()
}
fn steps<'a>(job: &[&'a str]) -> Vec<Vec<&'a str>> {
    let mut steps: Vec<Vec<&str>> = Vec::new();
    for &line in job {
        if line.starts_with("      - ") {
            steps.push(Vec::new());
        }
        if let Some(step) = steps.last_mut() {
            step.push(line);
        }
    }
    steps
}
/// A comment (leading or inline) that mentions a gate does not run it.
fn strip_shell_comment(line: &str) -> &str {
    line.split('#').next().unwrap_or("").trim_start()
}
fn runs(line: &str, gate: &str) -> bool {
    let line = strip_shell_comment(line);
    line.contains("cargo test ")
        && line
            .split_whitespace()
            .collect::<Vec<_>>()
            .windows(2)
            .any(|args| args == ["--test", gate])
}
/// The GPU list has 24 entries. Each general list has more than twice as many.
fn general_list(line: &str) -> bool {
    let line = strip_shell_comment(line);
    line.contains("cargo test ") && line.split_whitespace().filter(|w| *w == "--test").count() >= 30
}

const SNP_SMOKE: [&str; 7] = [
    r#"./target/release/silexc build --no-cache "$tmp/tee/mmio_snp_smoke.sx" --release --freestanding --target x86_64-unknown-none-elf --emit=mlir --out "$tmp/out_mmio_snp" --name mmio_snp_smoke"#,
    r#"grep -Fq '.byte 0xf3, 0x0f, 0x01, 0xd9' "$tmp/out_mmio_snp/mmio_snp_smoke.mlir""#,
    r#"grep -Fq 'llvm.mlir.global external @__silex_snp_ghcb() {alignment = 4096 : i64, dso_local}' "$tmp/out_mmio_snp/mmio_snp_smoke.mlir""#,
    "for value in 2147483649 2147483650 1022 60; do",
    r#"grep -Fqw "$value" "$tmp/out_mmio_snp/mmio_snp_smoke.mlir""#,
    "done",
    r#"mlir-opt --verify-diagnostics "$tmp/out_mmio_snp/mmio_snp_smoke.mlir" >/dev/null"#,
];

/// Complete commands of a `run: |` block, with continuations joined. Comments
/// and here-document bodies are data, so they are left out.
fn commands(step: &[&str]) -> Vec<String> {
    let mut lines = step
        .iter()
        .skip_while(|line| **line != "        run: |")
        .skip(1)
        .map(|line| line.trim());
    let mut out = Vec::new();
    while let Some(line) = lines.next() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut command = line.to_owned();
        while let Some(head) = command.strip_suffix('\\') {
            command = format!("{} {}", head.trim_end(), lines.next().unwrap());
        }
        if command.ends_with("<<'EOF'") {
            assert!(lines.any(|line| line == "EOF"), "open here-document");
        }
        out.push(command);
    }
    out
}

/// The SNP smoke must run unconditionally, in order, and any failure must fail
/// the step. Whole-command equality leaves no room for a suppressed status.
fn check_snp_smoke(ci: &str) -> Result<(), String> {
    let strict = job(ci, "gpu-strict-validation");
    let found: Vec<_> = steps(&strict)
        .into_iter()
        .filter(|step| step.iter().any(|line| line.contains("mmio_snp_smoke")))
        .collect();
    let [step] = &found[..] else {
        return Err(format!("{} SNP smoke steps", found.len()));
    };
    for key in ["if:", "continue-on-error:", "shell:"] {
        if step
            .iter()
            .any(|line| line.starts_with(&format!("        {key}")))
        {
            return Err(format!("step has {key}"));
        }
    }
    let commands = commands(step);
    if commands.first().map(String::as_str) != Some("set -euo pipefail") {
        return Err("no strict shell mode".into());
    }
    let source = r#"cat > "$tmp/tee/mmio_snp_smoke.sx" <<'EOF'"#;
    let Some(at) = commands.iter().position(|c| c == source) else {
        return Err("no SNP smoke source".into());
    };
    let active = commands.get(at + 1..=at + SNP_SMOKE.len()).unwrap_or(&[]);
    if active != SNP_SMOKE {
        return Err(format!("SNP smoke commands: {active:#?}"));
    }
    for command in active {
        for suppressed in ["||", "; true", "; :", "&", "#"] {
            if command.contains(suppressed) {
                return Err(format!("{suppressed} in {command}"));
            }
        }
    }
    let mut depth = 0;
    for command in &commands[..at] {
        match command.split([' ', ';']).next().unwrap() {
            "if" | "for" | "while" | "until" | "case" => depth += 1,
            "fi" | "done" | "esac" => depth -= 1,
            "set" if command != "set -euo pipefail" => return Err(command.clone()),
            "exit"
                if depth == 0
                    || command
                        .split_whitespace()
                        .nth(1)
                        .and_then(|s| s.parse::<u8>().ok())
                        .is_none_or(|code| code == 0) =>
            {
                return Err("early exit".into());
            }
            _ if command.ends_with('{') || command.ends_with('(') => return Err(command.clone()),
            _ => {}
        }
    }
    if depth == 0 {
        Ok(())
    } else {
        Err("conditional SNP smoke".into())
    }
}

#[test]
fn snp_smoke_rejects_suppressed_failures() {
    let ci = include_str!("../../../.github/workflows/ci.yml");
    check_snp_smoke(ci).unwrap();
    let start = ci
        .find("./target/release/silexc build --no-cache \"$tmp/tee/mmio_snp_smoke.sx\"")
        .unwrap();
    let last = SNP_SMOKE[SNP_SMOKE.len() - 1];
    let end = start + ci[start..].find(last).unwrap() + last.len();
    let block = &ci[start..end];
    let rejected = |label: &str, block: &str| {
        let bad = [&ci[..start], block, &ci[end..]].concat();
        assert_ne!(bad, ci, "{label}");
        assert!(check_snp_smoke(&bad).is_err(), "accepted: {label}");
    };
    let lines: Vec<_> = block.lines().collect();
    for i in 0..lines.len() {
        let with = |line: String| {
            let mut lines = lines.clone();
            lines[i] = &line;
            lines.join("\n")
        };
        for suffix in [" || true", " || :", "; true", " &"] {
            rejected(suffix, &with(format!("{}{suffix}", lines[i])));
        }
        let command = lines[i].trim_start();
        let indent = &lines[i][..lines[i].len() - command.len()];
        rejected("comment", &with(format!("{indent}# {command}")));
        rejected("removed", &with(String::new()));
    }
    rejected("subset", &block.replace(" 1022 60;", " 1022;"));
    rejected("set +e", &format!("set +e\n          {block}"));
    let bad = ci.replacen(
        "set -euo pipefail",
        "set -uo pipefail",
        ci.matches("set -euo pipefail").count(),
    );
    assert!(check_snp_smoke(&bad).is_err(), "strict shell mode");
    let at = "          cat > \"$tmp/tee/mmio_snp_smoke.sx\"";
    for text in [
        "          if false; then\n",
        "          exit 0\n",
        "          set +e\n",
    ] {
        let bad = ci.replacen(at, &format!("{text}{at}"), 1);
        assert_ne!(bad, ci);
        assert!(check_snp_smoke(&bad).is_err(), "accepted: {text}");
    }
}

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
    // Locate the general lists by job and size, not by a gate that they contain,
    // so that a shortened or removed list fails.
    for (workflow, name, expected) in [
        (ci, "check-and-test", 1),
        (ci, "native-macho", 2),
        (release, "test", 3),
    ] {
        let lists: Vec<_> = job(workflow, name)
            .into_iter()
            .filter(|line| general_list(line))
            .collect();
        assert_eq!(lists.len(), expected, "general test lists in {name}");
        for line in lists {
            for gate in [
                "m119_v211_fuzz_gate",
                "m119b_f031_budget",
                "m120_fs_strict_gpu_crls",
                "m121_gpu_rt_vk",
                "m122_avx_vnni_int8",
                "m123_v212_fuzz_gate",
                "m124_gpu_cc_activate",
                "m125_igvm_shared_windows",
                "m126_avx512_vnni",
                "m127_v213_fuzz_gate",
                "m128_fs_read_enclave_strict",
                "m129_igvm_guest_psc_mapgpa",
                "m130_tee_guest_ops",
                "m131_v214_fuzz_gate",
                "m132_snp_ghcb_mmio",
                "m133_tdx_quote_v5",
                "m134_igvm_multi_vcpu",
                "m135_v215_fuzz_gate",
                "m136_igvm_smp_dispatch",
                "m137_snp_per_ap_ghcb",
                "m138_tdx_v5_cross_module",
                "m139_v216_fuzz_gate",
                "m140_tdx_get_report",
                "m141_snp_guest_request",
                "m142_tdx_v5_relaunch_advised",
                "m143_v217_fuzz_gate",
            ] {
                assert!(runs(line, gate), "missing {gate} in {name}: {line}");
            }
        }
    }
    // Every explicit list, including the GPU and WASM lists, runs the gates from
    // v2.14 onwards.
    for (workflow, expected) in [(ci, 5), (release, 3)] {
        let lists: Vec<_> = workflow
            .lines()
            .filter(|line| {
                let line = strip_shell_comment(line);
                line.contains("cargo test ") && line.contains(" --test ")
            })
            .collect();
        assert_eq!(lists.len(), expected);
        for line in lists {
            for gate in [
                "m128_fs_read_enclave_strict",
                "m129_igvm_guest_psc_mapgpa",
                "m130_tee_guest_ops",
                "m131_v214_fuzz_gate",
                "m132_snp_ghcb_mmio",
                "m133_tdx_quote_v5",
                "m134_igvm_multi_vcpu",
                "m135_v215_fuzz_gate",
                "m136_igvm_smp_dispatch",
                "m137_snp_per_ap_ghcb",
                "m138_tdx_v5_cross_module",
                "m139_v216_fuzz_gate",
                "m140_tdx_get_report",
                "m141_snp_guest_request",
                "m142_tdx_v5_relaunch_advised",
                "m143_v217_fuzz_gate",
            ] {
                assert!(runs(line, gate), "missing {gate}: {line}");
            }
        }
    }
    for smoke in [
        "out_rtmr/rtmr_smoke",
        "out_mmio/mmio_smoke",
        "out_mmio_snp/mmio_snp_smoke",
        "out_smp_snp/smp_snp_smoke",
        "out_tdx_report/tdx_report_smoke",
        "out_snp_guest_req/snp_guest_req_smoke",
    ] {
        let cmd = format!(r#"mlir-opt --verify-diagnostics "$tmp/{smoke}.mlir""#);
        assert!(
            ci.lines()
                .any(|line| strip_shell_comment(line).contains(&cmd)),
            "missing active MLIR smoke validation: {cmd}"
        );
    }
    // No general list, and no other line with the M119 gate, is outside them.
    for workflow in [ci, release] {
        let count = |f: &dyn Fn(&str) -> bool| workflow.lines().filter(|l| f(l)).count();
        assert_eq!(count(&general_list), 3);
        assert_eq!(count(&|l| runs(l, "m119_v211_fuzz_gate")), 3);
    }
    // The Vulkan header and the SPIR-V tools must be present wherever a missing
    // tool fails the suites.
    let strict = ci
        .split_once("\n  gpu-strict-validation:\n")
        .unwrap()
        .1
        .lines()
        .take_while(|line| line.is_empty() || line.starts_with("    "))
        .collect::<Vec<_>>();
    for lines in [strict.clone(), release.lines().collect()] {
        assert!(
            lines
                .iter()
                .any(|line| line.contains("SILEX_REQUIRE_SPIRV_TOOLS"))
        );
        let install = lines
            .iter()
            .find(|line| line.contains("apt-get install"))
            .unwrap()
            .split_whitespace()
            .collect::<Vec<_>>();
        for package in [
            "mlir-18-tools",
            "spirv-tools",
            "libvulkan-dev",
            "llvm",
            "clang",
        ] {
            assert!(install.contains(&package), "missing {package}");
        }
    }
    // The SNP smoke must stay in this job. It checks the exit sequence, the
    // linker-owned page and the exact GHCB constants before MLIR validation.
    let active = |text: &str| {
        strict
            .iter()
            .position(|line| strip_shell_comment(line).contains(text))
            .unwrap_or_else(|| panic!("gpu-strict-validation: no active {text}"))
    };
    check_snp_smoke(ci).unwrap();
    let output = r#""$tmp/out_mmio_snp/mmio_snp_smoke.mlir""#;
    let build = active(r#"--emit=mlir --out "$tmp/out_mmio_snp" --name mmio_snp_smoke"#);
    let validate = active(&format!(
        "mlir-opt --verify-diagnostics {output} >/dev/null"
    ));
    assert!(active(r#"mlir-opt --verify-diagnostics "$tmp/out_mmio/mmio_smoke.mlir""#) < build);
    for check in [
        &format!("grep -Fq '.byte 0xf3, 0x0f, 0x01, 0xd9' {output}"),
        &format!(
            "grep -Fq 'llvm.mlir.global external @__silex_snp_ghcb() {{alignment = 4096 : i64, dso_local}}' {output}"
        ),
        "for value in 2147483649 2147483650 1022 60; do",
        &format!(r#"grep -Fqw "$value" {output}"#),
        "= tee_snp_mmio_read_u32(",
        "return tee_snp_mmio_write_u32(",
    ] {
        assert!(active(check) < validate, "{check}");
    }
    // The dispatch smoke follows. Its worker needs both linker-owned pages.
    let output = r#""$tmp/out_smp_snp/smp_snp_smoke.mlir""#;
    let source = active(r#"cat > "$tmp/tee/smp_snp_smoke.sx" <<'EOF'"#);
    let build = active(r#"--emit=mlir --out "$tmp/out_smp_snp" --name smp_snp_smoke"#);
    let compile = active(r#"silexc build --no-cache "$tmp/tee/smp_snp_smoke.sx""#);
    assert!(validate < source && source < compile && compile < build);
    assert!(
        strict[compile + 1].contains("--release --freestanding --target x86_64-unknown-none-elf")
    );
    for call in [
        "= tee_snp_mmio_read_u32(r, 0usize, inout dst);",
        "tee_smp_run(u, ",
    ] {
        let found = strict[source..compile]
            .iter()
            .any(|line| strip_shell_comment(line).contains(call));
        assert!(found, "{call}");
    }
    let verify = active(&format!(
        "mlir-opt --verify-diagnostics {output} >/dev/null"
    ));
    for symbol in ["__silex_smp_state", "__silex_snp_ghcb"] {
        let check = format!(
            "grep -Fq 'llvm.mlir.global external @{symbol}() {{alignment = 4096 : i64, dso_local}}' {output}"
        );
        assert!((build..verify).contains(&active(&check)), "{check}");
    }
    for line in &strict[compile..=verify] {
        for suppressed in ["||", ";", " & ", "set +e"] {
            assert!(!line.contains(suppressed), "{suppressed} in {line}");
        }
    }
    // The v2.17 smokes follow. Each one checks its intrinsic, its exit sequence
    // and its link symbol before MLIR validation, and no command hides a failure.
    let mut previous = verify;
    for (name, dir, call, checks) in [
        (
            "tdx_report_smoke",
            "out_tdx_report",
            "return tee_tdx_get_report(data, inout dst);",
            &[
                ".byte 0x66, 0x0f, 0x01, 0xcc",
                "llvm.mlir.global external @__silex_tdx_report() {dso_local} : i8",
            ][..],
        ),
        (
            "snp_guest_req_smoke",
            "out_snp_guest_req",
            "= tee_snp_guest_request(inout dma, 0usize, 4096usize, inout words[..]);",
            &[
                ".byte 0xf3, 0x0f, 0x01, 0xd9",
                "llvm.mlir.global external @__silex_snp_guest_req() {alignment = 4096 : i64, dso_local}",
                "arith.constant 2147483665 : i64",
                "arith.constant 28 : i8",
            ],
        ),
    ] {
        let output = format!(r#""$tmp/{dir}/{name}.mlir""#);
        let source = active(&format!(r#"cat > "$tmp/tee/{name}.sx" <<'EOF'"#));
        let call = active(call);
        let compile = active(&format!(r#"silexc build --no-cache "$tmp/tee/{name}.sx""#));
        let build = active(&format!(r#"--emit=mlir --out "$tmp/{dir}" --name {name}"#));
        let verify = active(&format!(
            "mlir-opt --verify-diagnostics {output} >/dev/null"
        ));
        assert!(
            previous < source && source < call && call < compile,
            "{name}"
        );
        assert_eq!(build, compile + 2, "{name}");
        assert!(
            strict[compile + 1]
                .contains("--release --freestanding --target x86_64-unknown-none-elf")
        );
        for check in checks {
            let check = active(&format!("grep -Fq '{check}' {output}"));
            assert!((build..verify).contains(&check), "{name}");
        }
        for line in &strict[compile..=verify] {
            for suppressed in ["||", ";", " & ", "set +e"] {
                assert!(!line.contains(suppressed), "{suppressed} in {line}");
            }
        }
        previous = verify;
    }
    // The variable must be set on the step that runs the suites.
    let suites: Vec<_> = steps(&strict)
        .into_iter()
        .filter(|step| step.iter().any(|line| line.contains("cargo test ")))
        .collect();
    let [step] = &suites[..] else {
        panic!("gpu-strict-validation needs one test step: {suites:?}")
    };
    let env = step
        .iter()
        .position(|line| *line == "        env:")
        .unwrap();
    assert!(
        step[env + 1..]
            .iter()
            .take_while(|line| line.starts_with("          "))
            .any(|line| *line == r#"          SILEX_REQUIRE_SPIRV_TOOLS: "1""#),
        "{step:?}"
    );
    assert!(
        step.iter()
            .any(|line| line.starts_with("        run: cargo test ")),
        "{step:?}"
    );
    assert_eq!(ci.matches("SILEX_REQUIRE_SPIRV_TOOLS").count(), 1);
    // One release step serves both systems, and macOS has no SPIR-V tools. The
    // Linux branch therefore exports the variable before its first test.
    let test = job(release, "test");
    let linux: Vec<_> = test
        .iter()
        .map(|line| line.trim())
        .skip_while(|line| *line != r#"if [ "$(uname -s)" = "Linux" ]; then"#)
        .take_while(|line| *line != "else")
        .collect();
    let at = |what: &str, f: &dyn Fn(&str) -> bool| {
        linux
            .iter()
            .position(|line| f(line))
            .unwrap_or_else(|| panic!("release Linux branch: no {what}"))
    };
    let install = at("libvulkan-dev", &|line| {
        line.starts_with("sudo apt-get ") && line.split_whitespace().any(|w| w == "libvulkan-dev")
    });
    let export = at("export", &|line| {
        line == "export SILEX_REQUIRE_SPIRV_TOOLS=1"
    });
    let first = at("test", &|line| line.starts_with("cargo test "));
    assert!(install < first && export < first);
    assert_eq!(release.matches("SILEX_REQUIRE_SPIRV_TOOLS").count(), 1);
    let tests = strict
        .iter()
        .map(|line| strip_shell_comment(line))
        .find(|line| line.contains("cargo test "))
        .unwrap()
        .split_whitespace()
        .collect::<Vec<_>>();
    for gate in [
        "m118_spv_bin_gpu_hardening",
        "m121_gpu_rt_vk",
        "m123_v212_fuzz_gate",
        "m124_gpu_cc_activate",
        "m125_igvm_shared_windows",
        "m126_avx512_vnni",
        "m127_v213_fuzz_gate",
        "m128_fs_read_enclave_strict",
        "m129_igvm_guest_psc_mapgpa",
        "m130_tee_guest_ops",
        "m131_v214_fuzz_gate",
        "m132_snp_ghcb_mmio",
        "m133_tdx_quote_v5",
        "m134_igvm_multi_vcpu",
        "m135_v215_fuzz_gate",
        "m136_igvm_smp_dispatch",
        "m137_snp_per_ap_ghcb",
        "m138_tdx_v5_cross_module",
        "m139_v216_fuzz_gate",
        "m140_tdx_get_report",
        "m141_snp_guest_request",
        "m142_tdx_v5_relaunch_advised",
        "m143_v217_fuzz_gate",
    ] {
        assert!(
            tests.windows(2).any(|args| args == ["--test", gate]),
            "gpu-strict-validation {gate}"
        );
    }
    for expected in [
        r#"doc["compiler_version"] == "2.17.0""#,
        r#"run["tool"]["driver"]["version"] == "2.17.0""#,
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
