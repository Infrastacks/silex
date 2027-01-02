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
            assert_eq!(version, "2.22.0");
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
    assert doc['schema_version'] == 1 and doc['compiler_version'] == '2.22.0'
sarif = report('check', '--no-cache', '--diag=sarif')
assert sarif['version'] == '2.1.0'
run, = sarif['runs']
assert run['tool']['driver']['version'] == '2.22.0'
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
/// One `cargo test` command with explicit `--test` names. Its workflow, job, step
/// and branch identify it, and never its length or the tests that it names.
struct TestList {
    release: bool,
    job: &'static str,
    step: &'static str,
    /// The first and the last line around the commands in the step.
    section: Option<(&'static str, &'static str)>,
    /// Everything before the first `--test`.
    command: &'static str,
    /// Run every integration test from M64 onwards.
    general: bool,
    /// More tests that the list must run.
    tests: &'static [&'static str],
}
const LINUX: Option<(&str, &str)> = Some((r#"if [ "$(uname -s)" = "Linux" ]; then"#, "else"));
const MACOS: Option<(&str, &str)> = Some(("else", "fi"));
const DEV: &str = "cargo test --offline --locked -p silexc --bin silexc";
const RELEASE: &str = "cargo test --offline --locked --release -p silexc";
const MACHO_STEP: &str = "Verify ARM64 Mach-O object and archive on both backends";
const RELEASE_STEP: &str = "Run platform release gate tests (offline, locked)";
const TEST_LISTS: [TestList; 8] = [
    TestList {
        release: false,
        job: "check-and-test",
        step: "Verify embedded std, native executables, FIFO workers, and silex-shell in release mode",
        section: None,
        command: RELEASE,
        general: true,
        tests: &[],
    },
    TestList {
        release: false,
        job: "native-macho",
        step: MACHO_STEP,
        section: None,
        command: DEV,
        general: true,
        tests: &[
            "m26", "m29", "m30", "m31", "m33", "m37", "m38", "m39", "m40", "m41", "m42", "m43",
            "m44", "m45", "m46", "m47", "m48", "m49", "m50", "m51", "m52", "m56", "m57", "m58",
            "m60", "m61", "m62", "m63",
        ],
    },
    TestList {
        release: false,
        job: "native-macho",
        step: MACHO_STEP,
        section: None,
        command: RELEASE,
        general: true,
        tests: &[],
    },
    TestList {
        release: false,
        job: "gpu-strict-validation",
        step: "Verify binary SPIR-V and GPU suites with live Vulkan 1.2 validation",
        section: None,
        command: RELEASE,
        general: false,
        tests: &[
            "m10_gpu",
            "m75_gpu_shared",
            "m78_simd_perf",
            "m83_simd_bf16_blocked",
            "m106_gpu_cc_spirv",
            "m118_spv_bin_gpu_hardening",
            "m121_gpu_rt_vk",
            "m123_v212_fuzz_gate",
            "m124_gpu_cc_activate",
            "m125_igvm_shared_windows",
            "m126_avx512_vnni",
            "m127_v213_fuzz_gate",
        ],
    },
    TestList {
        release: false,
        job: "wasm-strict-validation",
        step: "Run M23, M28, M29, M32, M33, M40, M44, M45 and M48 (wasi_entropy, stream I/O, WasiFd path_open, exact imports, Node digest and rejection controls)",
        section: None,
        command: "SILEX_REQUIRE_WASM_TOOLS=1 cargo test --offline --locked -p silexc",
        general: false,
        tests: &[
            "m23", "m28", "m29", "m32", "m33", "m40", "m44", "m45", "m48",
        ],
    },
    TestList {
        release: true,
        job: "test",
        step: RELEASE_STEP,
        section: LINUX,
        command: RELEASE,
        general: true,
        tests: &[],
    },
    TestList {
        release: true,
        job: "test",
        step: RELEASE_STEP,
        section: MACOS,
        command: DEV,
        general: true,
        tests: &["m49", "m51", "m60", "m61", "m62", "m63"],
    },
    TestList {
        release: true,
        job: "test",
        step: RELEASE_STEP,
        section: MACOS,
        command: RELEASE,
        general: true,
        tests: &[],
    },
];
/// Every list runs these gates, whatever its size. They are named here so that
/// the removal of a test file cannot remove the requirement.
const REQUIRED: [&str; 38] = [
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
    "m144_snp_take_vmpck",
    "m145_snp_ext_vlek",
    "m146_tdx_get_quote",
    "m147_v218_fuzz_gate",
    "m148_enclave_aead",
    "m149_snp_derived_key",
    "m150_attest_hardening",
    "m151_v219_fuzz_gate",
    "m152_enclave_crypto_closure",
    "m153_snp_cert_table_verify",
    "m154_tls_client_strict_spiffe",
    "m155_v220_fuzz_gate",
    "m156_enclave_sealed_blob",
    "m157_tls_spiffe_server",
    "m158_ecdsa_p384_sign",
    "m158_ecdsa_p384_tls",
    "m159_v221_fuzz_gate",
    "m160_tls_alpn",
    "m161_ocsp_verify",
    "m161_ocsp_stapling",
    "m162_tls_resumption",
    "m163_v222_fuzz_gate",
];
/// The general lists also run these gates.
const REQUIRED_GENERAL: [&str; 10] = [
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
];

/// The names of all integration tests.
fn test_files() -> BTreeSet<String> {
    fs::read_dir(root().join("crates/silexc/tests"))
        .unwrap()
        .filter_map(|e| {
            let name = e.unwrap().file_name().into_string().unwrap();
            name.strip_suffix(".rs").map(str::to_owned)
        })
        .collect()
}
fn milestone(test: &str) -> Option<u32> {
    let digits = test.strip_prefix('m')?;
    let end = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    digits[..end].parse().ok()
}
/// The only step of a job with this name. Neither the job nor the step may be
/// conditional or allowed to fail.
fn named_step<'a>(workflow: &'a str, job_name: &str, name: &str) -> Result<Vec<&'a str>, String> {
    let job = job(workflow, job_name);
    for key in ["    if:", "    continue-on-error:"] {
        if job.iter().any(|line| {
            line.starts_with(key)
                && !(job_name == "native-macho"
                    && *line == "    if: github.event_name == 'workflow_dispatch'")
        }) {
            return Err(format!("{job_name} has {key}"));
        }
    }
    let title = format!("      - name: {name}");
    let mut found = steps(&job);
    found.retain(|step| step[0] == title);
    let [step] = &found[..] else {
        return Err(format!("{} steps {name} in {job_name}", found.len()));
    };
    for key in ["if:", "continue-on-error:", "shell:"] {
        let key = format!("        {key}");
        if step.iter().any(|line| line.starts_with(&key)) {
            return Err(format!("step {name} has {key}"));
        }
    }
    Ok(step.clone())
}
/// The active lines of a step, without the `run:` key.
fn active_lines<'a>(step: &[&'a str]) -> Vec<&'a str> {
    step.iter()
        .map(|line| strip_shell_comment(line).trim())
        .map(|line| line.strip_prefix("run: ").unwrap_or(line))
        .filter(|line| !line.is_empty())
        .collect()
}
/// The lines between the only `first` line and the `last` line at the same `if`
/// depth.
fn section<'a, 'b>(lines: &'b [&'a str], first: &str, last: &str) -> Result<&'b [&'a str], String> {
    if lines.iter().filter(|line| **line == first).count() != 1 {
        return Err(format!("no single section {first}"));
    }
    let start = lines.iter().position(|line| *line == first).unwrap() + 1;
    let mut depth = 0;
    let len = lines[start..].iter().position(|line| {
        if depth == 0 && *line == last {
            return true;
        }
        match *line {
            "fi" => depth -= 1,
            line if line.starts_with("if ") => depth += 1,
            _ => {}
        }
        false
    });
    let len = len.ok_or_else(|| format!("section {first} has no {last}"))?;
    Ok(&lines[start..start + len])
}
fn explicit_list(line: &str) -> bool {
    line.contains("cargo test ") && line.contains(" --test ")
}

/// Every list is in its place and runs every test that it must run.
fn check_test_lists(ci: &str, release: &str) -> Result<(), String> {
    let files = test_files();
    for list in &TEST_LISTS {
        let at = format!("{} / {} / {}", list.job, list.step, list.command);
        let step = named_step(if list.release { release } else { ci }, list.job, list.step)?;
        let lines = active_lines(&step);
        let lines = match list.section {
            Some((first, last)) => section(&lines, first, last)?,
            None => &lines[..],
        };
        let prefix = format!("{} --test ", list.command);
        let found: Vec<_> = lines.iter().filter(|l| l.starts_with(&prefix)).collect();
        let [line] = found[..] else {
            return Err(format!("{} commands: {at}", found.len()));
        };
        // Only `--test name` pairs may follow, so nothing can filter the tests
        // or hide a failure.
        let words: Vec<_> = line[list.command.len()..].split_whitespace().collect();
        let mut tests = BTreeSet::new();
        for pair in words.chunks(2) {
            let ["--test", test] = pair else {
                return Err(format!("{pair:?} in {at}"));
            };
            if !files.contains(*test) || !tests.insert(*test) {
                return Err(format!("unknown or repeated {test} in {at}"));
            }
        }
        let general = list.general.then_some(&REQUIRED_GENERAL[..]);
        let mut required: BTreeSet<&str> = REQUIRED.iter().copied().collect();
        required.extend(list.tests);
        required.extend(general.into_iter().flatten());
        if list.general {
            let recent = files.iter().filter(|f| milestone(f) >= Some(64));
            required.extend(recent.map(String::as_str));
        }
        if let Some(test) = required.difference(&tests).next() {
            return Err(format!("missing {test} in {at}"));
        }
    }
    // No other step has a list that this table does not describe.
    for (workflow, release) in [(ci, false), (release, true)] {
        let found = workflow
            .lines()
            .filter(|line| explicit_list(strip_shell_comment(line)))
            .count();
        let expected = TEST_LISTS.iter().filter(|l| l.release == release).count();
        if found != expected {
            return Err(format!("{found} test lists, not {expected}"));
        }
    }
    Ok(())
}

#[test]
fn test_lists_reject_missing_tests() {
    let ci = include_str!("../../../.github/workflows/ci.yml");
    let release = include_str!("../../../.github/workflows/release.yml");
    assert_eq!(check_test_lists(ci, release), Ok(()));
    let mut lists = 0;
    for (workflow, is_release) in [(ci, false), (release, true)] {
        let lines: Vec<_> = workflow.lines().collect();
        let error = |changed: &[&str]| {
            let bad = changed.join("\n") + "\n";
            assert_ne!(bad, workflow);
            let result = if is_release {
                check_test_lists(ci, &bad)
            } else {
                check_test_lists(&bad, release)
            };
            result.expect_err("accepted a changed list")
        };
        let with = |at: usize, line: &str| {
            let mut changed = lines.clone();
            changed[at] = line;
            error(&changed)
        };
        for (at, line) in lines.iter().enumerate() {
            if !explicit_list(strip_shell_comment(line)) {
                continue;
            }
            lists += 1;
            // Drop each required gate alone.
            for gate in REQUIRED {
                let bad = line.replace(&format!(" --test {gate}"), "");
                let text = with(at, &bad);
                assert!(text.starts_with(&format!("missing {gate} ")), "{text}");
            }
            // A short list is still the same list, so its size hides nothing.
            let starts: Vec<_> = line.match_indices(" --test ").map(|(i, _)| i).collect();
            for keep in [1, 10, starts.len() / 2, starts.len() - 1] {
                let text = with(at, &line[..starts[keep]]);
                assert!(text.starts_with("missing "), "{keep}: {text}");
            }
            with(at, "");
            with(at, &line[..starts[0]]);
            for suffix in [" || true", " -- --skip m147", " --no-run", " &"] {
                with(at, &format!("{line}{suffix}"));
            }
            let start = line.len() - line.trim_start().len();
            with(at, &format!("{}# {}", &line[..start], &line[start..]));
            // The same command in another step does not count.
            let step = (0..at)
                .rfind(|&i| lines[i].starts_with("      - "))
                .unwrap();
            with(step, "      - name: Another step");
            for key in ["        if: false", "        continue-on-error: true"] {
                let mut changed = lines.clone();
                changed.insert(step + 1, key);
                error(&changed);
            }
        }
    }
    assert_eq!(lists, TEST_LISTS.len());
    // Each other test of a general list is required too.
    let line = ci
        .lines()
        .find(|line| line.contains(DEV) && explicit_list(line))
        .unwrap();
    for test in ["m26", "m64", "m103_tee_attest", "m119b_f031_budget"] {
        let short = line.replacen(&format!(" --test {test} "), " ", 1);
        let error = check_test_lists(&ci.replace(line, &short), release).unwrap_err();
        assert!(error.starts_with(&format!("missing {test} ")), "{error}");
    }
}

/// The unversioned tools that the tests use must be MLIR 18.
const MLIR_18: [&str; 4] = [
    "for tool in mlir-opt mlir-translate; do",
    r#"sudo ln -sf "$(command -v "${tool}-18")" "/usr/local/bin/$tool""#,
    r#""$tool" --version | grep -F 'LLVM version 18.'"#,
    "done",
];
const MLIR_SCRIPT: &str = "scripts/mlir18-smoke.sh";
const MLIR_BUILD: &str = "cargo build --offline --locked --release -p silexc";
const MLIR_RUN: &str = "bash scripts/mlir18-smoke.sh ./target/release/silexc";

/// Both workflows bind the tools to MLIR 18 before the first test, and run the
/// shared smoke script with the compiler that they built.
fn check_mlir_18(ci: &str, release: &str) -> Result<(), String> {
    let strict = "gpu-strict-validation";
    let install = "Install MLIR, SPIR-V validator, Vulkan header and disassembler tools";
    let build = "Fetch locked Cargo dependencies & build silexc";
    let smoke = "Validate and lower the v2.18 TEE intrinsics with MLIR 18";
    let tests = "Verify binary SPIR-V and GPU suites with live Vulkan 1.2 validation";
    let mut linux = vec![];
    for step in [install, build, tests, smoke] {
        let step = named_step(ci, strict, step)?;
        linux.extend(active_lines(&step).into_iter().skip(1));
    }
    let order: Vec<_> = steps(&job(ci, strict))
        .iter()
        .filter_map(|step| step[0].strip_prefix("      - name: "))
        .filter(|name| [install, build, smoke, tests].contains(name))
        .map(str::to_owned)
        .collect();
    if order != [install, build, tests, smoke] {
        return Err(format!("step order {order:?}"));
    }
    if !named_step(ci, strict, smoke)?.contains(&format!("        run: {MLIR_RUN}").as_str()) {
        return Err("the CI smoke step has another command".into());
    }
    let step = named_step(release, "test", RELEASE_STEP)?;
    let step = active_lines(&step);
    let (first, last) = LINUX.unwrap();
    for (name, lines, shell) in [
        ("ci.yml", &linux[..], &linux[..]),
        ("release.yml", section(&step, first, last)?, &step[1..]),
    ] {
        if shell.get(..2) != Some(&["|", "set -euo pipefail"][..]) {
            return Err(format!("{name}: no strict shell mode"));
        }
        if lines.iter().any(|line| line.starts_with("set +")) {
            return Err(format!("{name}: relaxed shell mode"));
        }
        let one = |what: &str| {
            let found: Vec<_> = (0..lines.len()).filter(|&i| lines[i] == what).collect();
            match found[..] {
                [at] => Ok(at),
                _ => Err(format!("{name}: {} of {what}", found.len())),
            }
        };
        let tools = one(MLIR_18[0])?;
        if lines.get(tools..tools + MLIR_18.len()) != Some(&MLIR_18[..]) {
            return Err(format!("{name}: the MLIR tools are not pinned to 18"));
        }
        let test = lines.iter().position(|l| l.starts_with("cargo test "));
        let (build, run) = (one(MLIR_BUILD)?, one(MLIR_RUN)?);
        if !(test.is_some_and(|test| tools < test) && tools < build && build < run) {
            return Err(format!("{name}: MLIR step order"));
        }
    }
    Ok(())
}

/// A smoke program: its name, its output directory, the call that it must make
/// and the text that its MLIR must contain.
type Smoke = (
    &'static str,
    &'static str,
    &'static str,
    &'static [&'static str],
);
const MLIR_SMOKES: [Smoke; 3] = [
    (
        "snp_take_vmpck_smoke",
        "out_snp_take_vmpck",
        "= tee_snp_take_vmpck(0u8, inout key[..]);",
        &[
            "llvm.mlir.global external @__silex_snp_secrets() {alignment = 4096 : i64, dso_local}",
            "llvm.store volatile",
        ],
    ),
    (
        "snp_ext_guest_req_smoke",
        "out_snp_ext_guest_req",
        "= tee_snp_extended_guest_request(inout dma, 0usize, 4096usize, 8192usize, 2usize, inout words[..]);",
        &[
            ".byte 0xf3, 0x0f, 0x01, 0xd9",
            "llvm.mlir.global external @__silex_snp_guest_req() {alignment = 4096 : i64, dso_local}",
            "arith.constant 2147483666 : i64",
            "arith.constant 128 : i8",
            "arith.constant 8 : i8",
            "arith.constant 28 : i8",
        ],
    ),
    (
        "tdx_get_quote_smoke",
        "out_tdx_get_quote",
        "= tee_tdx_get_quote(inout dma, 0usize, 8192usize, inout words[..]);",
        &[
            ".byte 0x66, 0x0f, 0x01, 0xcc",
            "llvm.mlir.global external @__silex_tdx_get_quote() {dso_local} : i8",
            "arith.constant 15360 : i64",
            "arith.constant 65538 : i64",
            "arith.constant 140737488355328 : i64",
        ],
    ),
];
/// The script must have exactly these commands, so none of them can be missing,
/// conditional or allowed to fail.
fn check_mlir_script(script: &str) -> Result<(), String> {
    let mut expected: Vec<String> = [
        "set -euo pipefail",
        r#"silexc="${1:?usage: scripts/mlir18-smoke.sh <silexc>}""#,
        r#"mlir_opt="$(command -v mlir-opt-18)""#,
        r#"mlir_translate="$(command -v mlir-translate-18)""#,
        r#""$mlir_opt" --version | grep -F 'LLVM version 18.'"#,
        r#""$mlir_translate" --version | grep -F 'LLVM version 18.'"#,
        r#"tmp="$(mktemp -d)""#,
        r#"trap 'rm -rf "$tmp"' EXIT"#,
        r#"cat > "$tmp/silex.toml" <<'EOF'"#,
    ]
    .map(str::to_owned)
    .to_vec();
    for (name, dir, call, checks) in MLIR_SMOKES {
        let source = format!(r#"cat > "$tmp/{name}.sx" <<'EOF'"#);
        let body = script.split_once(&format!("{source}\n"));
        let body = body.and_then(|(_, rest)| rest.split_once("\nEOF\n"));
        let calls = |(body, _): (&str, &str)| {
            body.lines()
                .any(|line| line.split("//").next().unwrap().contains(call))
        };
        if !body.is_some_and(calls) {
            return Err(format!("{name} does not call {call}"));
        }
        let mlir = format!(r#""$tmp/{dir}/{name}.mlir""#);
        let low = format!(r#""$tmp/{dir}/{name}.llvm.mlir""#);
        expected.push(source);
        expected.push(format!(
            r#""$silexc" build --no-cache "$tmp/{name}.sx" --release --freestanding --target x86_64-unknown-none-elf --emit=mlir --out "$tmp/{dir}" --name {name}"#
        ));
        expected.extend(
            checks
                .iter()
                .map(|text| format!("grep -Fq '{text}' {mlir}")),
        );
        expected.push(format!(
            r#""$mlir_opt" --verify-diagnostics {mlir} >/dev/null"#
        ));
        expected.push(format!(
            r#""$mlir_opt" --convert-scf-to-cf --canonicalize --convert-cf-to-llvm --convert-arith-to-llvm --convert-func-to-llvm --reconcile-unrealized-casts {mlir} -o {low}"#
        ));
        expected.push(format!(
            r#""$mlir_translate" --mlir-to-llvmir {low} >/dev/null"#
        ));
    }
    let found = shell_commands(script.lines());
    if found == expected {
        return Ok(());
    }
    let at = found.iter().zip(&expected).position(|(a, b)| a != b);
    let at = at.unwrap_or_else(|| found.len().min(expected.len()));
    Err(format!(
        "command {at}: {:?}, not {:?}",
        found.get(at),
        expected.get(at)
    ))
}

#[test]
fn mlir_18_smokes_run_in_both_workflows() {
    let ci = include_str!("../../../.github/workflows/ci.yml");
    let release = include_str!("../../../.github/workflows/release.yml");
    let script = fs::read_to_string(root().join(MLIR_SCRIPT)).unwrap();
    assert_eq!(check_mlir_18(ci, release), Ok(()));
    assert_eq!(check_mlir_script(&script), Ok(()));
    // The same change in either workflow must fail.
    for (from, to) in [
        (MLIR_RUN, "true"),
        (MLIR_RUN, &format!("{MLIR_RUN} || true")),
        (MLIR_RUN, &format!("# {MLIR_RUN}")),
        (MLIR_18[0], "for tool in mlir-opt; do"),
        ("${tool}-18", "${tool}"),
        ("${tool}-18", "${tool}-19"),
        (MLIR_18[2], r#""$tool" --version"#),
        (MLIR_18[2], &format!("{} || true", MLIR_18[2])),
        ("LLVM version 18.", "LLVM version 1"),
    ] {
        for (workflow, is_release) in [(ci, false), (release, true)] {
            let bad = workflow.replace(from, to);
            assert_ne!(bad, workflow, "{from}");
            let result = if is_release {
                check_mlir_18(ci, &bad)
            } else {
                check_mlir_18(&bad, release)
            };
            assert!(result.is_err(), "accepted {to}, release={is_release}");
        }
    }
    let relaxed = release.replacen("set -euo pipefail", "set -u", 1);
    assert!(check_mlir_18(ci, &relaxed).is_err());
    // Every command of the script is required.
    let lines: Vec<_> = script.lines().collect();
    let mut heredoc = false;
    for (i, line) in lines.iter().enumerate() {
        let data = heredoc;
        heredoc = line.ends_with("<<'EOF'") || (heredoc && *line != "EOF");
        if data || line.is_empty() || line.starts_with('#') || line.ends_with('\\') {
            continue;
        }
        for new in [
            String::new(),
            format!("{line} || true"),
            format!("# {line}"),
        ] {
            let mut bad = lines.clone();
            bad[i] = &new;
            // A removed line can also leave an open here-document.
            let bad = bad.join("\n") + "\n";
            let result = std::panic::catch_unwind(|| check_mlir_script(&bad));
            assert!(!matches!(result, Ok(Ok(()))), "accepted {new:?} for {line}");
        }
    }
    for (from, to) in [
        ("mlir-opt-18", "mlir-opt"),
        ("mlir-translate-18", "mlir-translate"),
        ("LLVM version 18.", "LLVM version"),
        ("= tee_tdx_get_quote(", "= tee_tdx_get_report("),
    ] {
        let bad = script.replace(from, to);
        assert_ne!(bad, script);
        assert!(check_mlir_script(&bad).is_err(), "accepted {to}");
    }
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

/// The complete commands of a `run: |` block.
fn commands(step: &[&str]) -> Vec<String> {
    let run = step.iter().skip_while(|line| **line != "        run: |");
    shell_commands(run.skip(1).copied())
}
/// Complete shell commands, with continuations joined. Comments and
/// here-document bodies are data, so they are left out.
fn shell_commands<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut lines = lines.map(str::trim);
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
    check_test_lists(ci, release).unwrap();
    check_mlir_18(ci, release).unwrap();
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
    // `check_mlir_18` covers the v2.18 smokes.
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
    for expected in [
        r#"doc["compiler_version"] == "2.22.0""#,
        r#"run["tool"]["driver"]["version"] == "2.22.0""#,
    ] {
        assert!(ci.contains(expected), "{expected}");
    }
}
