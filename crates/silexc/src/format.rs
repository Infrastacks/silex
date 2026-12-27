//! This command runs alone in a single-threaded process. Pin the parent as
//! the working directory so rename never resolves a mutable ancestor path.

use silex_diag::{DiagBag, Diagnostic, ErrorCode, SourceMap, Span};
use silex_fmt::FmtError;
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
};

#[cfg(target_os = "macos")]
pub(super) const NOFOLLOW_NONBLOCK: i32 = 0x0100 | 0x0004;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
pub(super) const NOFOLLOW_NONBLOCK: i32 = 0o100_000 | 0o4000;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
))]
pub(super) const NOFOLLOW_NONBLOCK: i32 = 0o400_000 | 0o4000;
#[cfg(not(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64"
        )
    )
)))]
compile_error!("unsupported target OS/architecture for O_NOFOLLOW");

fn identity(m: &fs::Metadata) -> (u64, u64) {
    (m.dev(), m.ino())
}
fn ensure(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(
            "unsafe path, symlink, non-regular file or concurrent change",
        ))
    }
}
pub(super) fn enter(dir: &Path) -> io::Result<()> {
    ensure(dir.is_absolute())?;
    for part in dir.components() {
        let path = Path::new(part.as_os_str());
        let before = fs::symlink_metadata(path)?;
        ensure(before.is_dir())?;
        env::set_current_dir(path)?;
        ensure(identity(&before) == identity(&fs::metadata(".")?))?;
    }
    Ok(())
}
pub(super) fn source(path: &Path) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("sx"))
}

pub(super) const ENTRY_LIMIT: usize = 16_384;

#[derive(Default)]
struct Budget {
    entries: usize,
    files: usize,
    bytes: u64,
}

fn limit(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other("fmt traversal limit exceeded"))
    }
}

#[derive(Clone, Copy)]
enum Scope<'a> {
    Direct,
    NonMember,
    Member(&'a super::workspace::Member),
}

#[derive(Default)]
pub(super) struct Collection {
    scanned: BTreeSet<PathBuf>,
    paths: BTreeMap<PathBuf, fs::Metadata>,
    budget: Budget,
}

impl Collection {
    fn collect(
        &mut self,
        path: &Path,
        depth: usize,
        require_regular_file: bool,
        scope: Scope<'_>,
    ) -> io::Result<()> {
        let Some(name) = path.file_name() else {
            return Err(io::Error::other("expected a source path"));
        };
        enter(path.parent().unwrap())?;
        let meta = fs::symlink_metadata(name)?;
        if require_regular_file {
            ensure(meta.is_file())?;
        }
        if meta.is_dir() {
            limit(depth <= 64)?;
            enter(path)?;
            ensure(identity(&meta) == identity(&fs::metadata(".")?))?;
            let mut children = Vec::new();
            for entry in fs::read_dir(".")? {
                self.budget.entries += 1;
                limit(self.budget.entries <= ENTRY_LIMIT)?;
                let name = entry?.file_name();
                let vendor = name.eq_ignore_ascii_case("vendor");
                let child = path.join(&name);
                match scope {
                    Scope::Direct if depth > 0 && name.eq_ignore_ascii_case("silex.toml") => {
                        let file = super::admission::confined(&child)?;
                        let text = super::lockfile::read_input(&file)?;
                        if silex_typeck::manifest::workspace_members(&text).is_some() {
                            return Err(io::Error::other(
                                "cannot descend into a nested virtual workspace",
                            ));
                        }
                    }
                    Scope::Member(m) if vendor || m.nested.contains(&child) => {}
                    Scope::NonMember if vendor || name.eq_ignore_ascii_case("silex.toml") => {
                        return Err(io::Error::other(
                            "select this member through its virtual workspace",
                        ));
                    }
                    _ => children.push(child),
                }
            }
            children.sort();
            for child in children {
                self.collect(&child, depth + 1, false, scope)
                    .map_err(|e| io::Error::other(format!("{}: {e}", child.display())))?;
            }
        } else {
            ensure(meta.is_file())?;
            if source(path) {
                self.budget.files += 1;
                self.budget.bytes = self.budget.bytes.saturating_add(meta.len());
                limit(self.budget.files <= 4096 && self.budget.bytes <= 64 * 1024 * 1024)?;
                self.paths.insert(path.to_owned(), meta);
            } else if depth == 0 {
                return Err(io::Error::other("expected a .sx file"));
            }
        }
        Ok(())
    }

    // Direct non-member inputs reuse these paths. Each workspace member
    // gets a separate scan when its formatter runs.
    pub(super) fn preflight(
        &mut self,
        input: &Path,
        dir: &Path,
        member: Option<&super::workspace::Member>,
    ) -> io::Result<()> {
        let cwd = env::current_dir()?;
        let result = self.collect(
            dir,
            0,
            false,
            member.map_or(Scope::NonMember, Scope::Member),
        );
        env::set_current_dir(cwd)?;
        result?;
        self.scanned.insert(input.to_owned());
        Ok(())
    }
}

fn unchanged(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    identity(a) == identity(b)
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
        && a.len() == b.len()
}
fn replace(path: &Path, meta: &fs::Metadata, text: &str) -> io::Result<()> {
    enter(path.parent().unwrap())?;
    let name = path.file_name().unwrap();
    replace_in_parent(Path::new(name), meta, text, |_| Ok(()))
}

// A private staging directory protects the source of rename. Reject shared
// writable parents, where another user could move that directory itself.
// As with other editors, processes with the same credentials are trusted.
fn replace_in_parent(
    name: &Path,
    meta: &fs::Metadata,
    text: &str,
    before_commit: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    let parent = name
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    ensure(fs::metadata(parent)?.mode() & 0o022 == 0)?;
    let stage = parent.join(format!(
        ".silex-fmt-{}-{}.tmp",
        std::process::id(),
        meta.ino()
    ));
    fs::DirBuilder::new().mode(0o700).create(&stage)?;
    let temp = stage.join("source");
    let staging = fs::symlink_metadata(&stage)?;
    let result = (|| {
        ensure(
            staging.is_dir()
                && staging.mode() & 0o777 == 0o700
                && staging.uid() == fs::metadata(parent)?.uid(),
        )?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(text.as_bytes())?;
        file.set_permissions(meta.permissions())?;
        file.sync_all()?;
        before_commit(&temp)?;
        ensure(identity(&staging) == identity(&fs::symlink_metadata(&stage)?))?;
        ensure(identity(&file.metadata()?) == identity(&fs::symlink_metadata(&temp)?))?;
        ensure(unchanged(meta, &fs::symlink_metadata(name)?))?;
        fs::rename(&temp, name)
    })();
    if result.is_err()
        && staging.is_dir()
        && fs::symlink_metadata(&stage).is_ok_and(|m| identity(&m) == identity(&staging))
    {
        let _ = fs::remove_file(&temp);
    }
    let _ = fs::remove_dir(stage);
    result
}

#[test]
fn reject_swapped_entries() {
    use std::os::unix::fs::symlink;
    let dir = super::TempDirGuard::create("fmt-race").unwrap();
    let path = dir.0.join("a.sx");
    let other = dir.0.join("other");
    fs::write(&other, "protected").unwrap();
    for swap_source in [true, false] {
        fs::write(&path, "original").unwrap();
        let meta = fs::metadata(&path).unwrap();
        let result = replace_in_parent(&path, &meta, "changed", |temp| {
            let victim = if swap_source { temp } else { &path };
            fs::remove_file(victim)?;
            symlink(&other, victim)
        });
        assert!(result.is_err());
        assert_eq!(fs::read_to_string(&other).unwrap(), "protected");
        if swap_source {
            assert_eq!(fs::read_to_string(&path).unwrap(), "original");
        } else {
            assert!(path.is_symlink());
        }
    }
}
fn code(error: &FmtError) -> ErrorCode {
    match error {
        FmtError::NestingLimitExceeded => ErrorCode::E0113_NESTING_LIMIT_EXCEEDED,
        FmtError::InvalidInput => ErrorCode::E0901_FMT_INVALID_INPUT,
        FmtError::ChangedAst | FmtError::InvalidOutput | FmtError::Unstable => {
            ErrorCode::E0902_FMT_AST_MISMATCH
        }
    }
}
#[test]
fn mismatch() {
    assert_eq!(
        code(&FmtError::ChangedAst),
        ErrorCode::E0902_FMT_AST_MISMATCH
    );
}
fn run(
    mut collection: Collection,
    args: &[String],
    member: Option<&super::workspace::Member>,
    failure: &mut ErrorCode,
    json: bool,
    d: &mut DiagBag,
    sources: &mut SourceMap,
) -> io::Result<bool> {
    let cwd = fs::canonicalize(env::current_dir()?)?;
    let mut check = false;
    let mut supplied = member.is_some();
    for arg in args {
        if matches!(arg.as_str(), "--diag=json" | "--diag=human" | "--no-cache") {
            continue;
        }
        if arg == "--check" && !check {
            check = true;
            continue;
        }
        if arg.starts_with('-')
            || arg.is_empty()
            || Path::new(arg)
                .components()
                .any(|p| p == std::path::Component::ParentDir)
        {
            return Err(io::Error::other(format!("invalid argument: {arg}")));
        }
        supplied = true;
        if collection.scanned.contains(Path::new(arg)) {
            continue;
        }
        let path = cwd.join(arg);
        #[cfg(target_os = "macos")]
        let path = {
            let mut resolved = path;
            if Path::new(arg).is_absolute() {
                for prefix in [Path::new("/tmp"), Path::new("/var")] {
                    if let Ok(rest) = resolved.strip_prefix(prefix)
                        && !rest.as_os_str().is_empty()
                        && fs::symlink_metadata(prefix)?.uid() == 0
                    {
                        resolved = fs::canonicalize(prefix)?.join(rest);
                        break;
                    }
                }
            }
            resolved
        };
        collection
            .collect(&path, 0, source(Path::new(arg)), Scope::Direct)
            .map_err(|e| io::Error::other(format!("{arg}: {e}")))?;
    }
    if let Some(m) = member {
        collection.collect(&m.dir, 0, false, Scope::Member(m))?;
    }
    if !supplied {
        return Err(io::Error::other("expected fmt [--check] <path...>"));
    }
    let mut changes = Vec::new();
    for (path, meta) in collection.paths {
        enter(path.parent().unwrap())?;
        let mut file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(NOFOLLOW_NONBLOCK)
            .open(path.file_name().unwrap())?;
        ensure(unchanged(&meta, &file.metadata()?))?;
        let mut input = String::new();
        Read::by_ref(&mut file)
            .take(meta.len() + 1)
            .read_to_string(&mut input)?;
        ensure(input.len() as u64 == meta.len() && unchanged(&meta, &file.metadata()?))?;
        let output = silex_fmt::format_source(&input, silex_diag::FileId(0)).map_err(|e| {
            *failure = code(&e);
            io::Error::other(format!("{}: {e:?}", path.display()))
        })?;
        if output != input {
            changes.push((path, meta, output));
        }
    }
    for (path, meta, output) in &changes {
        if check {
            if json {
                let id = sources.add_file(path.display().to_string(), String::new());
                d.push(Diagnostic::error(
                    ErrorCode::E0901_FMT_INVALID_INPUT,
                    Span::new(id, 0, 0),
                    "file needs formatting",
                ));
            } else {
                println!("{}", path.display());
            }
        } else {
            replace(path, meta, output)?;
        }
    }
    Ok(!check || changes.is_empty())
}
pub fn command(
    collection: Collection,
    args: &[String],
    member: Option<&super::workspace::Member>,
) -> ExitCode {
    let json = args
        .iter()
        .rev()
        .find(|s| matches!(s.as_str(), "--diag=json" | "--diag=human"))
        .is_some_and(|s| s == "--diag=json");
    let mut failure = ErrorCode::E0903_FMT_IO_ERROR;
    let mut d = DiagBag::new();
    let mut sources = SourceMap::default();
    let result = run(
        collection,
        args,
        member,
        &mut failure,
        json,
        &mut d,
        &mut sources,
    );
    if json {
        if let Err(e) = &result {
            d.push(Diagnostic::error(failure, Span::dummy(), e.to_string()));
        }
        super::workspace::json(member.map(|m| m.name.as_str()), &d.render_json(&sources));
    }
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            if !json {
                eprintln!("fmt: {failure}: {e}");
            }
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn regular_operand_rejects_directory_swap() {
        // enter() changes process cwd. Isolate the collection step from parallel tests.
        if env::var_os("SILEX_TEST_FMT_SWAP").is_none() {
            let status = std::process::Command::new(env::current_exe().unwrap())
                .args([
                    "--exact",
                    "format::tests::regular_operand_rejects_directory_swap",
                ])
                .env("SILEX_TEST_FMT_SWAP", "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let guard = super::super::TempDirGuard::create("fmt-swap").unwrap();
        let path = guard.0.canonicalize().unwrap().join("probe.sx");
        fs::write(&path, "module m").unwrap();
        let regular = source(&path);
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        fs::write(path.join("inner.sx"), "module m").unwrap();
        let mut files = Collection::default();
        assert!(files.collect(&path, 0, regular, Scope::Direct).is_err());
        assert!(files.paths.is_empty());
    }

    #[test]
    fn nofollow_open_rejects_symlink() {
        let guard = super::super::TempDirGuard::create("fmt-nofollow").unwrap();
        let dir = &guard.0;
        let target = dir.join("real.sx");
        let link = dir.join("link.sx");
        fs::write(&target, "pub fn f() -> u64 { return 1; }\n").unwrap();
        symlink(&target, &link).unwrap();
        let res = fs::OpenOptions::new()
            .read(true)
            .custom_flags(NOFOLLOW_NONBLOCK)
            .open(&link);
        assert!(res.is_err(), "O_NOFOLLOW must reject symlink open");
    }
}
