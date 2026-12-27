//! Single-user check acceleration. A hit supplies no proofs to code generation.
use super::{
    BuildMode, SourceMap, core_lib,
    sha256::{digest, field},
};
use std::path::PathBuf;
const SCHEMA: &str = "silex-check-cache-v1";
const BUILD: &str = env!("SILEXC_BUILD_FINGERPRINT");

pub fn directory_error(err: &io::Error) -> super::Diagnostic {
    super::Diagnostic::error(
        super::ErrorCode::E0603_CODEGEN_ERROR,
        super::Span::dummy(),
        format!("cannot save or restore working directory for cache: {err}"),
    )
}

pub struct Cache {
    pub locked: bool,
    pub mode: BuildMode<'static>,
    pub cli_profile: Option<super::CpuProfile>,
    dir: Option<PathBuf>,
    pending: Option<storage::Entry>,
    pub status: &'static str,
}
impl Cache {
    pub fn new(dir: Option<PathBuf>, locked: bool, mode: BuildMode<'static>) -> Self {
        Self {
            dir,
            locked,
            mode,
            cli_profile: None,
            pending: None,
            status: "disabled",
        }
    }
    pub fn enabled(&self) -> bool {
        self.dir.is_some()
    }
    pub fn disable(&mut self) {
        self.dir = None;
    }
    pub fn lookup(
        &mut self,
        layout: silex_ast::TargetLayout,
        package: bool,
        manifest: Option<&str>,
        lock: Option<&str>,
        files: &mut [(String, silex_diag::FileId)],
        sources: &SourceMap,
    ) -> io::Result<bool> {
        let Some(dir) = self.dir.as_ref() else {
            return Ok(false);
        };
        let mut key = Vec::new();
        field(&mut key, "schema", SCHEMA.as_bytes());
        field(&mut key, "compiler", BUILD.as_bytes());
        field(&mut key, "target", layout.triple.as_bytes());
        field(
            &mut key,
            "cpu_profile",
            self.mode.cpu_profile.name().as_bytes(),
        );
        field(
            &mut key,
            "layout",
            &[layout.pointer_bytes, layout.pointer_align],
        );
        field(
            &mut key,
            "endian",
            format!("{:?}", layout.endian).as_bytes(),
        );
        field(
            &mut key,
            "flags",
            &[
                self.locked.into(),
                self.mode.freestanding.into(),
                self.mode.release.into(),
                package.into(),
            ],
        );
        field(
            &mut key,
            "stack",
            self.mode
                .limit
                .map(u64::to_be_bytes)
                .as_slice()
                .as_flattened(),
        );
        // Manifest discovery is the first and only producer of a root file ID.
        if let Some(settings) = manifest {
            field(&mut key, "settings", settings.as_bytes());
            field(
                &mut key,
                "manifest",
                sources
                    .get(silex_diag::FileId(0))
                    .unwrap()
                    .content
                    .as_bytes(),
            );
        } else {
            field(&mut key, "no-manifest", b"");
        }
        if let Some(text) = lock {
            field(&mut key, "lock", text.as_bytes());
        } else {
            field(&mut key, "no-lock", b"");
        }
        files.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, id) in files {
            field(&mut key, "path", name.as_bytes());
            field(
                &mut key,
                "source",
                sources.get(*id).unwrap().content.as_bytes(),
            );
        }
        for (name, src) in core_lib::LIBRARY {
            field(&mut key, "embedded-module", name.as_bytes());
            field(&mut key, "embedded", src.as_bytes());
        }
        let Some((hit, pending)) = storage::lookup(dir, &digest(key))? else {
            return Ok(false);
        };
        self.pending = pending;
        self.status = if hit { "hit" } else { "miss" };
        Ok(hit)
    }
    pub fn publish(self) -> io::Result<()> {
        if let Some(entry) = self.pending {
            entry.write()?;
        }
        Ok(())
    }
}

#[cfg(not(unix))]
mod storage {
    pub struct Entry;
    pub fn lookup(_: &std::path::Path, _: &str) -> std::io::Result<Option<(bool, Option<Entry>)>> {
        Ok(None)
    }
    impl Entry {
        pub fn write(self) -> std::io::Result<()> {
            Ok(())
        }
    }
}

#[cfg(unix)]
mod storage {
    use super::{BUILD, SCHEMA};
    use crate::format::NOFOLLOW_NONBLOCK;
    use std::{
        env, fs,
        io::{self, Read, Write},
        os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        path::{Path, PathBuf},
        sync::atomic::{AtomicU64, Ordering},
    };
    const GROUP_AND_OTHER: u32 = 0o077;
    type Identity = (u64, u64);
    fn identity(m: &fs::Metadata) -> Identity {
        (m.dev(), m.ino())
    }
    fn require(ok: bool) -> io::Result<()> {
        if ok {
            Ok(())
        } else {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }
    // As in format::enter, pin one component at a time in the single-threaded CLI.
    fn anchored<T>(
        dir: &Path,
        create: bool,
        op: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<Option<T>> {
        walk(dir, create, |_, _| Ok(()), op)
    }
    // Cache I/O failures disable reuse. Failure to save or restore the
    // working directory must stop the command before any further file I/O.
    fn walk<T>(
        dir: &Path,
        create: bool,
        mut check: impl FnMut(&Path, &fs::Metadata) -> io::Result<()>,
        op: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<Option<T>> {
        let cwd = env::current_dir()?;
        let cwd_meta = fs::metadata(".")?;
        let result = (|| {
            for part in dir.components() {
                let name = Path::new(part.as_os_str());
                if create
                    && matches!(fs::symlink_metadata(name),Err(e) if e.kind()==io::ErrorKind::NotFound)
                {
                    match fs::DirBuilder::new().mode(0o700).create(name) {
                        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
                        _ => (),
                    }
                }
                let before = fs::symlink_metadata(name)?;
                require(before.is_dir())?;
                env::set_current_dir(name)?;
                let after = fs::metadata(".")?;
                require(identity(&before) == identity(&after))?;
                check(name, &after)?;
            }
            op()
        })();
        env::set_current_dir(&cwd)?;
        require(identity(&cwd_meta) == identity(&fs::metadata(".")?))?;
        Ok(result.ok())
    }
    fn temp() -> io::Result<(String, fs::File)> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        for _ in 0..32 {
            let name = format!(
                ".silex-{}-{}.tmp",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(NOFOLLOW_NONBLOCK)
                .open(&name)
            {
                Ok(file) => return Ok((name, file)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
                Err(e) => return Err(e),
            }
        }
        Err(io::ErrorKind::AlreadyExists.into())
    }
    pub struct Entry {
        dir: PathBuf,
        id: Identity,
        uid: u32,
        name: String,
        record: String,
    }
    impl Entry {
        fn validate(&self) -> io::Result<()> {
            let m = fs::metadata(".")?;
            require(
                m.is_dir()
                    && identity(&m) == self.id
                    && m.uid() == self.uid
                    && m.mode() & GROUP_AND_OTHER == 0,
            )
        }
        fn matches(&self, f: fs::File) -> io::Result<bool> {
            let m = f.metadata()?;
            require(
                m.is_file()
                    && m.uid() == self.uid
                    && m.mode() & GROUP_AND_OTHER == 0
                    && m.len() <= 4096,
            )?;
            let mut bytes = Vec::new();
            f.take(4097).read_to_end(&mut bytes)?;
            // Exact canonical JSON is a depth-one grammar. Reject duplicates, extra
            // fields, alternate encodings and trailing data without recursive parsing.
            Ok(bytes == self.record.as_bytes())
        }
        pub fn write(self) -> io::Result<()> {
            anchored(&self.dir, false, || {
                self.validate()?;
                let (tmp, mut f) = temp()?;
                let result = (|| {
                    f.write_all(self.record.as_bytes())?;
                    f.flush()?;
                    f.sync_all()?;
                    self.validate()?;
                    require(
                        matches!(fs::symlink_metadata(&self.name),Err(e) if e.kind()==io::ErrorKind::NotFound),
                    )?;
                    fs::rename(&tmp, &self.name)
                })();
                if result.is_err() {
                    let _ = fs::remove_file(tmp);
                }
                result
            })?;
            Ok(())
        }
    }
    use super::OBJECT_SCHEMA;
    const MAX_OBJ: u64 = 67_108_864;
    const MAX_JSON: u64 = 65_536;

    fn object_dir<T>(
        dir: &Path,
        create: bool,
        op: impl FnOnce(u32) -> io::Result<T>,
    ) -> io::Result<Option<T>> {
        let cwd = env::current_dir()?;
        let relative = dir.strip_prefix(&cwd).unwrap_or(dir);
        if relative
            .components()
            .any(|c| c == std::path::Component::ParentDir)
        {
            return Ok(None);
        }
        // Compare non-root owners with the probe's effective uid below.
        let owner = std::cell::Cell::new(None);
        walk(
            relative,
            create,
            |_, m| {
                if m.mode() & 0o1000 == 0 {
                    require(m.mode() & 0o022 == 0)?;
                    if m.uid() != 0 {
                        require(
                            owner
                                .replace(Some(m.uid()))
                                .is_none_or(|uid| uid == m.uid()),
                        )?;
                    }
                }
                Ok(())
            },
            || {
                let m = fs::metadata(".")?;
                require(m.mode() & GROUP_AND_OTHER == 0)?;
                let (probe, file) = temp()?;
                let meta = file.metadata();
                fs::remove_file(probe)?;
                let uid = meta?.uid();
                require(m.uid() == uid && owner.get().is_none_or(|id| id == uid))?;
                op(uid)
            },
        )
    }

    pub fn object_entry(path: &Path, output: &Path) -> io::Result<Option<Entry>> {
        let dir = std::path::absolute(path)?;
        #[cfg(target_os = "macos")]
        let dir = if dir.starts_with("/tmp") || dir.starts_with("/var") {
            Path::new("/private").join(dir.strip_prefix("/").unwrap())
        } else {
            dir
        };
        object_dir(&dir, true, |uid| {
            let id = identity(&fs::metadata(".")?);
            for parent in output.ancestors() {
                match fs::metadata(parent) {
                    Ok(m) => require(identity(&m) != id)?,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                    Err(e) => return Err(e),
                }
            }
            require(super::separate(&dir, output))?;
            Ok(Entry {
                dir: dir.clone(),
                id,
                uid,
                name: String::new(),
                record: String::new(),
            })
        })
    }
    impl Entry {
        fn read_file(&self, name: &str, limit: u64, exact: Option<u64>) -> io::Result<Vec<u8>> {
            self.validate()?;
            let f = fs::OpenOptions::new()
                .read(true)
                .custom_flags(NOFOLLOW_NONBLOCK)
                .open(name)?;
            let m = f.metadata()?;
            require(
                m.is_file()
                    && m.uid() == self.uid
                    && m.mode() & GROUP_AND_OTHER == 0
                    && (!name.ends_with(".sha256") || m.mode() & 0o7777 == 0o600)
                    && m.len() <= limit
                    && exact.is_none_or(|n| n == m.len()),
            )?;
            let mut bytes = Vec::new();
            f.take(limit).read_to_end(&mut bytes)?;
            require(bytes.len() as u64 == m.len())?;
            Ok(bytes)
        }
        pub fn read_tool(&self, name: &str, prefix: &str) -> io::Result<Option<String>> {
            object_dir(&self.dir, false, |_| {
                let len = (prefix.len() + 64) as u64;
                let data = self.read_file(name, len, Some(len))?;
                let hash = data
                    .strip_prefix(prefix.as_bytes())
                    .ok_or(io::ErrorKind::InvalidData)?;
                require(
                    hash.len() == 64
                        && hash
                            .iter()
                            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c)),
                )?;
                String::from_utf8(hash.to_vec()).map_err(io::Error::other)
            })
        }
        pub fn write_tool(&self, name: &str, data: &[u8]) -> io::Result<()> {
            object_dir(&self.dir, false, |_| self.replace(name, data))?;
            Ok(())
        }
        pub fn read_object(&self, key: &str) -> io::Result<Option<Vec<u8>>> {
            object_dir(&self.dir, false, |_| {
                let manifest = self.read_file(&format!("{key}.v1.json"), MAX_JSON, None)?;
                // Accept only the canonical, flat JSON grammar written below.
                let prefix =
                    format!("{{\"schema\":\"{OBJECT_SCHEMA}\",\"key\":\"{key}\",\"obj_len\":");
                let (length, hash) = std::str::from_utf8(&manifest)
                    .ok()
                    .and_then(|s| s.strip_prefix(&prefix))
                    .and_then(|s| s.strip_suffix("\"}\n"))
                    .and_then(|s| s.split_once(",\"obj_sha256\":\""))
                    .ok_or(io::ErrorKind::InvalidData)?;
                let n = length.parse::<u64>().map_err(io::Error::other)?;
                require(n <= MAX_OBJ && length == n.to_string())?;
                let bytes = self.read_file(&format!("{key}.v1.o"), MAX_OBJ, Some(n))?;
                require(crate::sha256::stream(bytes.as_slice())? == hash)?;
                Ok(bytes)
            })
        }
        fn replace(&self, name: &str, data: &[u8]) -> io::Result<()> {
            self.validate()?;
            let (tmp, mut file) = temp()?;
            let result = (|| {
                file.write_all(data)?;
                file.flush()?;
                file.sync_all()?;
                self.validate()?;
                fs::rename(&tmp, name)
            })();
            if result.is_err() {
                let _ = fs::remove_file(tmp);
            }
            result
        }
        pub fn write_object(&self, key: &str, bytes: &[u8]) -> io::Result<()> {
            if bytes.len() as u64 > MAX_OBJ {
                return Ok(());
            }
            let hash = crate::sha256::stream(bytes)?;
            let json = format!(
                "{{\"schema\":\"{OBJECT_SCHEMA}\",\"key\":\"{key}\",\"obj_len\":{},\"obj_sha256\":\"{hash}\"}}\n",
                bytes.len()
            );
            if json.len() as u64 > MAX_JSON {
                return Ok(());
            }
            object_dir(&self.dir, false, |_| {
                self.replace(&format!("{key}.v1.o"), bytes)?;
                self.replace(&format!("{key}.v1.json"), json.as_bytes())
            })?;
            Ok(())
        }
    }
    pub fn lookup(path: &Path, key: &str) -> io::Result<Option<(bool, Option<Entry>)>> {
        let mut dir = std::path::absolute(path)?;
        if cfg!(target_os = "macos") && (dir.starts_with("/tmp") || dir.starts_with("/var")) {
            dir = Path::new("/private").join(dir.strip_prefix("/").unwrap());
        }
        anchored(&dir, true, || {
            let m = fs::metadata(".")?;
            require(m.is_dir() && m.mode() & GROUP_AND_OTHER == 0)?;
            let (probe, f) = temp()?;
            let meta = f.metadata();
            fs::remove_file(probe)?;
            let (dir_dev, dir_ino) = identity(&m);
            let entry = Entry {
                dir: dir.clone(),
                id: (dir_dev, dir_ino),
                uid: meta?.uid(),
                name: format!("{key}.v1.json"),
                record: format!(
                    "{{\"schema\":\"{SCHEMA}\",\"fingerprint\":\"{BUILD}\",\"key\":\"{key}\",\"dir_dev\":{dir_dev},\"dir_ino\":{dir_ino},\"status\":\"ok\"}}\n"
                ),
            };
            entry.validate()?;
            match fs::OpenOptions::new()
                .read(true)
                .custom_flags(NOFOLLOW_NONBLOCK)
                .open(&entry.name)
            {
                Ok(f) => Ok((entry.matches(f).unwrap_or(false), None)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((false, Some(entry))),
                Err(_) => Ok((false, None)),
            }
        })
    }
}

use silex_codegen_mlir::ClangInvocation;
use std::{cell::Cell, io, path::Path};
const OBJECT_SCHEMA: &str = "silex-clang-obj-cache-v1";

pub struct Objects {
    pub settings: String,
    dir: Option<PathBuf>,
    output: PathBuf,
    pub status: Cell<Option<&'static str>>,
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_ns: i128,
    ctime_ns: i128,
}
#[cfg(unix)]
impl Stamp {
    fn new(m: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        let ns = |s: i64, n: i64| i128::from(s) * 1_000_000_000 + i128::from(n);
        Self {
            dev: m.dev(),
            ino: m.ino(),
            size: m.size(),
            mtime_ns: ns(m.mtime(), m.mtime_nsec()),
            ctime_ns: ns(m.ctime(), m.ctime_nsec()),
        }
    }
    fn eligible(self) -> bool {
        use std::time::{SystemTime, UNIX_EPOCH};
        self.size >= 1_048_576
            && SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .is_ok_and(|age| age.as_nanos().cast_signed() - self.ctime_ns >= 2_000_000_000)
    }
}
#[cfg(unix)]
struct Tool {
    program: PathBuf,
    path: PathBuf,
    stamp: Stamp,
}
#[cfg(unix)]
impl Tool {
    fn unchanged(&self) -> bool {
        resolve(&self.program).is_ok_and(|p| {
            p == self.path && p.metadata().is_ok_and(|m| Stamp::new(&m) == self.stamp)
        })
    }
    fn hash(
        program: &Path,
        path: PathBuf,
        entry: &storage::Entry,
    ) -> io::Result<Option<(Self, String)>> {
        let mut file = std::fs::File::open(&path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Ok(None);
        }
        let stamp = Stamp::new(&meta);
        let tool = Self {
            program: program.to_owned(),
            path,
            stamp,
        };
        let name = format!(
            "{}.sha256",
            digest(tool.path.as_os_str().as_encoded_bytes().to_vec())
        );
        let prefix = format!(
            "v1 {name} {} {} {} {} {} ",
            stamp.dev, stamp.ino, stamp.size, stamp.mtime_ns, stamp.ctime_ns
        );
        let eligible = stamp.eligible();
        let cached = if eligible {
            entry.read_tool(&name, &prefix)?
        } else {
            None
        };
        let hash = match &cached {
            Some(hash) => hash.clone(),
            None => crate::sha256::stream(&mut file)?,
        };
        if Stamp::new(&file.metadata()?) != stamp {
            return Ok(None);
        }
        if eligible && cached.is_none() && stamp.eligible() {
            entry.write_tool(&name, format!("{prefix}{hash}").as_bytes())?;
        }
        Ok(Some((tool, hash)))
    }
}
pub struct Pending {
    #[cfg(unix)]
    entry: storage::Entry,
    #[cfg(unix)]
    key: String,
    #[cfg(unix)]
    tool: Tool,
}
impl Pending {
    pub fn publish(self, bytes: &[u8]) -> io::Result<()> {
        #[cfg(unix)]
        if self.tool.unchanged() {
            self.entry.write_object(&self.key, bytes)?;
        }
        Ok(())
    }
}

impl Objects {
    pub fn bind_windows(&mut self, windows: silex_codegen_mlir::boot_image::Windows) {
        use std::fmt::Write as _;
        for (base, size) in windows.regions() {
            write!(self.settings, "|mmio={base}:{size}").unwrap();
        }
        if let Some(size) = windows.dma_bytes() {
            write!(self.settings, "|dma={size}").unwrap();
        }
    }
    pub fn new(dir: Option<PathBuf>, output: PathBuf) -> Self {
        let dir = dir.filter(|dir| {
            !std::env::vars_os().any(|(name, _)| {
                let name = name.as_encoded_bytes();
                name.starts_with(b"LD_") || name.starts_with(b"DYLD_")
            }) && separate(dir, &output)
        });
        Self {
            dir,
            output,
            settings: String::new(),
            status: Cell::new(None),
        }
    }
    pub fn compile(
        &self,
        invocation: &ClangInvocation<'_>,
        run: &mut dyn FnMut() -> io::Result<Vec<u8>>,
        pending: &mut Option<Pending>,
    ) -> io::Result<Vec<u8>> {
        #[cfg(unix)]
        if let Some(dir) = &self.dir
            && let program = Path::new(&invocation.program)
            && let Ok(path) = resolve(program)
            && let Some(entry) = storage::object_entry(dir, &self.output)?
            && let Some((tool, binary)) = Tool::hash(program, path, &entry)?
            && let Ok(key) = object_key(invocation, &tool.path, &binary, &self.settings)
        {
            if let Some(bytes) = entry.read_object(&key)?
                && tool.unchanged()
            {
                if self.status.get().is_none() {
                    self.status.set(Some("hit"));
                }
                return Ok(bytes);
            }
            self.status.set(Some("miss"));
            let bytes = run()?;
            *pending = Some(Pending { entry, key, tool });
            return Ok(bytes);
        }
        self.status.set(Some("bypassed"));
        run()
    }
}

#[cfg(unix)]
fn resolve(program: &Path) -> io::Result<PathBuf> {
    use std::{env, os::unix::fs::PermissionsExt};
    let path = if program.components().count() > 1 {
        program.to_owned()
    } else {
        env::split_paths(&env::var_os("PATH").ok_or(io::ErrorKind::NotFound)?)
            .map(|d| d.join(program))
            .find(|p| {
                p.metadata()
                    .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            })
            .ok_or(io::ErrorKind::NotFound)?
    }
    .canonicalize()?;
    #[cfg(target_os = "macos")]
    let path = if path == Path::new("/usr/bin/clang") {
        use std::os::unix::ffi::OsStrExt;
        let found = std::process::Command::new("/usr/bin/xcrun")
            .args(["--find", "clang"])
            .output()?;
        if !found.status.success() {
            return Err(io::ErrorKind::NotFound.into());
        }
        Path::new(std::ffi::OsStr::from_bytes(found.stdout.trim_ascii())).canonicalize()?
    } else {
        path
    };
    Ok(path)
}

#[cfg(unix)]
fn object_key(
    call: &ClangInvocation<'_>,
    path: &Path,
    binary: &str,
    settings: &str,
) -> io::Result<String> {
    let mut key = Vec::new();
    field(&mut key, "settings", settings.as_bytes());
    field(&mut key, "schema", OBJECT_SCHEMA.as_bytes());
    field(&mut key, "cpu_profile", call.cpu_profile.name().as_bytes());
    field(&mut key, "build", BUILD.as_bytes());
    field(
        &mut key,
        "ir",
        crate::sha256::stream(call.llvm_ir)?.as_bytes(),
    );
    for arg in &call.argv {
        field(&mut key, "arg", arg.as_encoded_bytes());
    }
    field(&mut key, "debug", &[u8::from(call.debug)]);
    field(&mut key, "program", call.program.as_encoded_bytes());
    field(&mut key, "path", path.as_os_str().as_encoded_bytes());
    field(&mut key, "binary", binary.as_bytes());
    field(
        &mut key,
        "version",
        crate::sha256::stream(call.version)?.as_bytes(),
    );
    Ok(digest(key))
}

// Resolve existing output aliases even when the final directories do not exist.
fn normalized(path: &Path) -> io::Result<PathBuf> {
    let mut result = PathBuf::new();
    for component in std::path::absolute(path)?.components() {
        if component == std::path::Component::ParentDir {
            result.pop();
            continue;
        }
        result.push(component);
        match result.canonicalize() {
            Ok(p) => result = p,
            Err(e) if e.kind() == io::ErrorKind::NotFound && result.symlink_metadata().is_err() => {
            }
            Err(e) => return Err(e),
        }
    }
    Ok(result)
}
pub fn separate(dir: &Path, out: &Path) -> bool {
    matches!((normalized(dir),normalized(out)),(Ok(a),Ok(b)) if !a.starts_with(&b)&&!b.starts_with(&a))
}

#[cfg(all(test, unix))]
#[test]
fn boot_windows_change_object_key() {
    use silex_codegen_mlir::{CpuProfile, boot_image::Windows};
    let call = ClangInvocation {
        cpu_profile: CpuProfile::Baseline,
        program: "clang".into(),
        argv: vec![],
        version: b"clang",
        llvm_ir: b"identical IR",
        debug: false,
    };
    let key = |base, size, dma| {
        let mut windows = Windows::default();
        windows.push(base, size).unwrap();
        windows.set_dma(dma).unwrap();
        let mut objects = Objects::new(None, PathBuf::new());
        objects.bind_windows(windows);
        object_key(&call, Path::new("clang"), "binary", &objects.settings).unwrap()
    };
    let original = key(0xd000_0000, 4096, 4096);
    assert_ne!(original, key(0xd001_0000, 4096, 4096));
    assert_ne!(original, key(0xd000_0000, 8192, 4096));
    assert_ne!(original, key(0xd000_0000, 4096, 8192));
}
