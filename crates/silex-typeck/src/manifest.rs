//! Zero-dependency root `silex.toml` build-policy loader.
//!
//! Root `silex.toml` is authoritative for the root package and all dependencies:
//! ```toml
//! [package]
//! name = "my_pkg"
//! version = "0.1.0"
//!
//! [policy]
//! capabilities = ["Crypto", "Declassify"]
//! trusted_ffi_files = ["src/ffi_crypto.sx"]
//!
//! [[ffi_imports]]
//! symbol = "ct_eq_bytes"
//! caps = ["Crypto"]
//! params = ["let Slice[u8]@enclave", "let Slice[u8]@enclave"]
//! ret = "bool@host"
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use silex_ast::CapKind;
use silex_diag::{DiagBag, Diagnostic, ErrorCode, FileId, SourceMap, Span};

/// Approved `extern "C"` import signature in the root build policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FfiImportPolicy {
    pub symbol: String,
    pub caps: Vec<CapKind>,
    pub params: Vec<String>,
    pub ret: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DependencySpec {
    pub aliases: BTreeSet<String>,
    pub source: DepSource,
    pub capabilities: BTreeSet<CapKind>,
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum PackageId {
    Root,
    Core,
    Dep { key: String, lock_digest: String },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CpuProfile {
    #[default]
    Baseline,
    X86_64V3,
    X86_64VnniInt8,
    X86_64Avx512Vnni,
    Armv8Dotprod,
}
impl CpuProfile {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::X86_64V3 => "x86-64-v3",
            Self::X86_64VnniInt8 => "x86-64-vnni-int8",
            Self::X86_64Avx512Vnni => "x86-64-avx512-vnni",
            Self::Armv8Dotprod => "armv8-dotprod",
        }
    }
    pub fn supports(self, target: &str) -> bool {
        match self {
            Self::Baseline => true,
            Self::X86_64V3 | Self::X86_64VnniInt8 | Self::X86_64Avx512Vnni => {
                target == "x86_64-unknown-linux-gnu"
            }
            Self::Armv8Dotprod => {
                matches!(target, "aarch64-unknown-linux-gnu" | "aarch64-apple-darwin")
            }
        }
    }
}
impl std::fmt::Display for CpuProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}
impl std::str::FromStr for CpuProfile {
    type Err = &'static str;
    fn from_str(name: &str) -> Result<Self, Self::Err> {
        [
            Self::Baseline,
            Self::X86_64V3,
            Self::X86_64VnniInt8,
            Self::X86_64Avx512Vnni,
            Self::Armv8Dotprod,
        ]
        .into_iter()
        .find(|p| p.name() == name)
        .ok_or("unknown CPU profile")
    }
}

/// Authoritative root build policy parsed from `silex.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildPolicy {
    pub boot_mmio: Option<Vec<(u64, u64)>>,
    pub dma_shared_bytes: Option<u64>,
    pub cpu_profile: Option<CpuProfile>,
    pub max_shared_bytes: Option<u64>,
    pub config: BTreeMap<String, silex_ast::Literal>,
    pub policy_aliases: BTreeMap<String, String>,
    pub config_digest: String,
    pub test_caps: Option<BTreeSet<CapKind>>,
    /// Package-relative source directories assigned by the workspace resolver.
    pub workspace_roots: BTreeMap<String, String>,
    pub dependencies: BTreeMap<String, DependencySpec>,
    /// Verified snapshots, populated only by the offline loader.
    pub loaded_dependencies: BTreeMap<String, (String, BuildPolicy)>,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub capabilities: BTreeSet<CapKind>,
    pub trusted_ffi_files: BTreeSet<String>,
    pub ffi_imports: Vec<FfiImportPolicy>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DepSource {
    Vendor(String),
    Workspace(String),
}

impl Default for DepSource {
    fn default() -> Self {
        Self::Vendor(String::new())
    }
}

impl DepSource {
    fn identity(&self) -> &str {
        match self {
            Self::Vendor(path) | Self::Workspace(path) => path,
        }
    }
}

fn valid_dependency(name: &str, spec: &DependencySpec) -> bool {
    !name.is_empty()
        && !silex_ast::is_embedded_root(name)
        && name
            .bytes()
            .enumerate()
            .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || i > 0 && b.is_ascii_digit())
        && match &spec.source {
            DepSource::Workspace(key) => key == name,
            DepSource::Vendor(path) => path.strip_prefix("vendor/").is_some_and(|s| {
                !s.is_empty() && !s.contains(['.', '/', '\\', '"']) && !s.contains(char::is_control)
            }),
        }
}

pub fn has_root_tables(content: &str) -> bool {
    logical_lines(content).lines().any(|line| {
        let line = strip_comment(line).trim();
        line.strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .is_some_and(|s| matches!(s.trim(), "config" | "policy_aliases" | "gpu" | "boot"))
            || line
                .strip_prefix("[[")
                .and_then(|s| s.strip_suffix("]]"))
                .is_some_and(|s| s.trim() == "ffi_imports")
    })
}

/// A virtual root has exactly one table and one assignment. Keep workspace
/// detection separate from package parsing so mixed documents fail closed.
pub fn workspace_members(content: &str) -> Option<Result<Vec<String>, &'static str>> {
    let header = |s: &str| {
        s.strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .is_some_and(|s| s.trim() == "workspace")
    };
    if !content.lines().any(|s| header(strip_comment(s).trim())) {
        return None;
    }
    let lines = logical_lines(content);
    let mut lines = lines.lines().map(str::trim).filter(|s| !s.is_empty());
    let mut parse = || {
        if !header(lines.next()?) {
            return None;
        }
        let (key, values) = lines.next()?.split_once('=')?;
        if key.trim() != "members" || lines.next().is_some() {
            return None;
        }
        let paths = parse_toml_string_array(values.trim(), Span::dummy(), &mut DiagBag::new())?;
        (1..=64).contains(&paths.len()).then_some(paths)
    };
    Some(parse().ok_or("expected only [workspace] with 1 to 64 members"))
}

enum Document<'a> {
    Root,
    WorkspaceIndex,
    Vendor,
    VendorLock(&'a mut DiagBag),
    WorkspaceDependency,
}

pub(crate) fn inout_denial(mut denial: Diagnostic, names: &str) -> Diagnostic {
    denial.message = format!(
        "{}; cannot delegate through a RootCap service with inout parameters {names}",
        denial.message
    );
    denial.with_suggested_fix("Avoid inout parameters on delegated RootCap services. Use local buffers and return a minimal value.")
}

// The graph gate runs before name resolution. Only offer a signature fix
// when the root calls this import and its data types are unambiguous.
fn blocked_service(
    modules: &[&silex_ast::Module],
    policy: &BuildPolicy,
    key: &str,
    cap: &CapKind,
) -> Option<String> {
    use silex_ast::{BaseTypeKind as T, MemorySpace, ParamMode, TopItem};
    let data = |ty: &silex_ast::SpacedType| {
        let mut base = &ty.base.kind;
        while let T::Slice(elem) | T::MutSlice(elem) | T::Array { elem, .. } = base {
            base = &elem.kind;
        }
        matches!(base, T::Prim(_) | T::Unit | T::Never)
    };
    for m in modules
        .iter()
        .filter(|m| m.path.len() > 1 && m.path[0].name == key)
    {
        for item in &m.items {
            let (owner, functions) = match item {
                TopItem::Fn(f) => (None, std::slice::from_ref(f)),
                TopItem::Impl(i) if i.trait_ref.is_none() && i.type_params.is_empty() => {
                    let T::Named { name, .. } = &i.target.kind else {
                        continue;
                    };
                    (Some(name.name.as_str()), i.methods.as_slice())
                }
                _ => continue,
            };
            for f in functions {
                if !root_entry(f)
                    || !f.params.iter().skip(1).all(|p| data(&p.ty))
                    || !f.ret.as_ref().is_none_or(data)
                    || (*cap == CapKind::Declassify
                        && f.params
                            .iter()
                            .any(|p| p.ty.space.is_some_and(|s| s != MemorySpace::Host)))
                {
                    continue;
                }
                let names: Vec<_> = f
                    .params
                    .iter()
                    .filter(|p| p.mode == ParamMode::Inout)
                    .map(|p| format!("'{}'", p.name.name))
                    .collect();
                let matches_call = |callee: &silex_ast::Expr, args: &[silex_ast::CallArg]| {
                    use silex_ast::ExprKind as E;
                    let target = match &callee.kind {
                        E::Ident(id) => owner.is_none() && id.name == f.name.name,
                        E::EnumVariantPath {
                            enum_name, variant, ..
                        } => owner == Some(enum_name.name.as_str()) && variant.name == f.name.name,
                        _ => false,
                    };
                    target
                        && args.len() == f.params.len()
                        && args
                            .iter()
                            .zip(&f.params)
                            .all(|(a, p)| a.is_inout == (p.mode == ParamMode::Inout))
                };
                if !names.is_empty()
                    && modules.iter().any(|root| {
                        !root.path.first().is_some_and(|id| {
                            policy.dependencies.contains_key(&id.name)
                                || silex_ast::is_embedded_root(&id.name)
                        }) && root.imports.iter().any(|import| {
                            import
                                .path
                                .iter()
                                .map(|i| &i.name)
                                .eq(m.path.iter().map(|i| &i.name))
                                && import
                                    .names
                                    .iter()
                                    .any(|i| i.name == owner.unwrap_or(&f.name.name))
                        }) && root.items.iter().any(|item| match item {
                            TopItem::Fn(caller) => has_call(&caller.body, &matches_call),
                            TopItem::ExportFn(caller) => has_call(&caller.body, &matches_call),
                            TopItem::Test(test) => has_call(&test.body, &matches_call),
                            TopItem::Impl(i) if i.trait_ref.is_none() => i
                                .methods
                                .iter()
                                .any(|method| has_call(&method.body, &matches_call)),
                            _ => false,
                        })
                    })
                {
                    return Some(names.join(", "));
                }
            }
        }
    }
    None
}

fn root_entry(f: &silex_ast::FnDecl) -> bool {
    f.is_pub
        && f.type_params.is_empty()
        && f.params.first().is_some_and(|p| {
            p.mode == silex_ast::ParamMode::Let
                && matches!(p.ty.base.kind, silex_ast::BaseTypeKind::RootCap)
        })
}

type CallPredicate<'a> = dyn Fn(&silex_ast::Expr, &[silex_ast::CallArg]) -> bool + 'a;

fn has_call(block: &silex_ast::Block, matches: &CallPredicate<'_>) -> bool {
    use silex_ast::{ExprKind as E, StmtKind as S};
    fn calls(e: &silex_ast::Expr, matches: &CallPredicate<'_>) -> bool {
        let visit = |x: &silex_ast::Expr| calls(x, matches);
        let nested = |b: &silex_ast::Block| has_call(b, matches);
        match &e.kind {
            E::Call { callee, args, .. } => {
                matches(callee, args) || visit(callee) || args.iter().any(|a| visit(&a.expr))
            }
            E::Try(x)
            | E::Cast { expr: x, .. }
            | E::Unary { operand: x, .. }
            | E::Field { base: x, .. }
            | E::Sink(x)
            | E::Old(x)
            | E::ArrayRepeat { value: x, .. } => visit(x),
            E::Binary { lhs, rhs, .. }
            | E::Index {
                base: lhs,
                index: rhs,
            } => visit(lhs) || visit(rhs),
            E::ArrayLit(values) => values.iter().any(visit),
            E::StructLit { fields, .. } => fields.iter().any(|field| visit(&field.value)),
            E::Slice { base, start, end } => {
                visit(base)
                    || start.as_deref().is_some_and(visit)
                    || end.as_deref().is_some_and(visit)
            }
            E::Block(b) | E::Loop { body: b } => nested(b),
            E::ForRange {
                start, end, body, ..
            } => visit(start) || visit(end) || nested(body),
            E::Forall {
                start, end, body, ..
            } => visit(start) || visit(end) || visit(body),
            E::While { cond, body, .. } => visit(cond) || nested(body),
            E::If {
                cond,
                then_block,
                else_branch,
            } => {
                visit(cond)
                    || nested(then_block)
                    || else_branch.as_ref().is_some_and(|branch| match branch {
                        silex_ast::ElseBranch::If(e) => visit(e),
                        silex_ast::ElseBranch::Block(b) => nested(b),
                    })
            }
            E::Match { scrutinee, arms } => visit(scrutinee) || arms.iter().any(|a| visit(&a.body)),
            E::Literal(_) | E::Unit | E::Ident(_) | E::EnumVariantPath { .. } => false,
        }
    }
    block.stmts.iter().any(|s| match &s.kind {
        S::Let { init, .. } | S::Var { init, .. } | S::Expr(init) | S::Return(Some(init)) => {
            calls(init, matches)
        }
        S::Assign { target, value } => calls(target, matches) || calls(value, matches),
        _ => false,
    }) || block.tail.as_deref().is_some_and(|e| calls(e, matches))
}

impl BuildPolicy {
    pub fn source_owner(&self, file: &str) -> Option<&str> {
        self.checked_source_owner(file).ok().flatten()
    }

    pub(crate) fn checked_source_owner(&self, file: &str) -> Result<Option<&str>, ()> {
        let Some(parent) = Path::new(file).parent() else {
            return Ok(None);
        };
        let mut nested = false;
        for (key, spec) in &self.dependencies {
            let dir = match &spec.source {
                DepSource::Vendor(path) => path,
                DepSource::Workspace(_) => {
                    let Some(path) = self.workspace_roots.get(key) else {
                        continue;
                    };
                    path
                }
            };
            if parent == Path::new(dir) {
                return Ok(Some(key));
            }
            nested |= parent.starts_with(dir);
        }
        if nested { Err(()) } else { Ok(None) }
    }
    pub fn uses_workspace(&self) -> bool {
        self.dependencies
            .values()
            .any(|s| matches!(s.source, DepSource::Workspace(_)))
    }

    pub(crate) fn grant(&self, k: &CapKind, s: Span, d: &mut DiagBag) {
        if let Some(denial) = self.grant_denial(k, s) {
            d.push(denial);
        }
    }

    pub(crate) fn grant_denial(&self, k: &CapKind, s: Span) -> Option<Diagnostic> {
        if self
            .capabilities
            .iter()
            .any(|g| silex_ast::policy_subsumes(k, g))
        {
            return None;
        }
        let code = if *k == CapKind::Alloc {
            ErrorCode::E0508_CAP_UNAUTHORIZED
        } else {
            ErrorCode::E0503_MANIFEST_CAP_DENIED
        };
        let mut denial =
            Diagnostic::error(code, s, format!("policy does not grant {}", k.as_str()))
                .with_required_capability(k.as_str());
        if code == ErrorCode::E0503_MANIFEST_CAP_DENIED {
            denial = denial.with_suggested_fix(code.explanation());
        }
        Some(denial)
    }

    pub(crate) fn check_import_grants(&self, span: Span, diags: &mut DiagBag) {
        for import in &self.ffi_imports {
            for cap in &import.caps {
                self.grant(cap, span, diags);
            }
        }
    }

    pub(crate) fn check_dependency_grant(
        &self,
        key: &str,
        cap: &CapKind,
        span: Span,
        d: &mut DiagBag,
    ) {
        if matches!(cap, CapKind::Sandbox | CapKind::Stdio)
            || !self.dependencies.get(key).is_some_and(|spec| {
                spec.capabilities
                    .iter()
                    .any(|g| silex_ast::policy_subsumes(cap, g))
            })
        {
            d.push(
                Diagnostic::error(
                    ErrorCode::E0503_MANIFEST_CAP_DENIED,
                    span,
                    format!("parent does not grant {} to {key}", cap.as_str()),
                )
                .with_required_capability(cap.as_str())
                .with_suggested_fix(ErrorCode::E0503_MANIFEST_CAP_DENIED.explanation()),
            );
        }
    }

    pub fn check_dependencies(&self, span: Span, d: &mut DiagBag) {
        self.check_graph(std::iter::empty(), span, d);
    }
    pub fn check_graph<'a>(
        &self,
        modules: impl Iterator<Item = &'a silex_ast::Module>,
        span: Span,
        d: &mut DiagBag,
    ) {
        // Only the root can delegate to locked services. The concrete call checker
        // also rejects authority-bearing arguments/results and disallowed effects.
        let entry = |f: &silex_ast::FnDecl| {
            root_entry(f)
                && !f
                    .params
                    .iter()
                    .any(|p| p.mode == silex_ast::ParamMode::Inout)
        };
        let modules: Vec<_> = modules.collect();
        let services = modules
            .iter()
            .filter(|m| {
                m.path.len() > 1
                    && m.items.iter().any(|item| match item {
                        silex_ast::TopItem::Fn(f) => entry(f),
                        silex_ast::TopItem::Impl(i)
                            if i.trait_ref.is_none() && i.type_params.is_empty() =>
                        {
                            i.methods.iter().any(entry)
                        }
                        _ => false,
                    })
            })
            .map(|m| &m.path[0].name)
            .collect::<BTreeSet<_>>();
        let mut names = BTreeSet::new();
        let mut paths = BTreeSet::new();
        for (key, spec) in &self.dependencies {
            if !valid_dependency(key, spec)
                || !names.insert(key.to_ascii_lowercase())
                || !paths.insert(spec.source.identity().to_ascii_lowercase())
            {
                invalid(span, d, "invalid or colliding dependency key or path");
            }
        }
        for (key, (_, dep)) in &self.loaded_dependencies {
            if !self.dependencies.contains_key(key) || !dep.loaded_dependencies.is_empty() {
                invalid(span, d, "unexpected loaded dependency");
                continue;
            }
            if !dep.ffi_imports.is_empty() || !dep.trusted_ffi_files.is_empty() {
                d.push(Diagnostic::error(
                    ErrorCode::E0504_UNTRUSTED_FFI,
                    span,
                    "dependency cannot declare C interfaces",
                ));
            }
            for cap in &self.dependencies[key].capabilities {
                // Only an explicit root service grant can exceed the caller's authority.
                let delegatable = dep.capabilities.contains(cap)
                    && matches!(
                        cap,
                        CapKind::ProcExec(_)
                            | CapKind::Declassify
                            | CapKind::Fs {
                                mode: silex_ast::FsMode::ReadOnly,
                                ..
                            }
                    );
                if delegatable && services.contains(key) {
                    continue;
                }
                if let Some(mut denial) = self.grant_denial(cap, span) {
                    if delegatable && let Some(names) = blocked_service(&modules, self, key, cap) {
                        denial = inout_denial(denial, &names);
                    }
                    d.push(denial);
                }
            }
            for cap in &dep.capabilities {
                self.check_dependency_grant(key, cap, span, d);
            }
            for (name, edge) in &dep.dependencies {
                if self
                    .dependencies
                    .get(name)
                    .is_none_or(|spec| spec.source != edge.source)
                    || !self.loaded_dependencies.contains_key(name)
                {
                    invalid(span, d, "missing or mismatched dependency edge");
                    return;
                }
                let child = &self.loaded_dependencies[name].1;
                for grant in &edge.capabilities {
                    dep.grant(grant, span, d);
                }
                for cap in &child.capabilities {
                    let root_service_cap = services.contains(name)
                        && self.dependencies[name].capabilities.contains(cap)
                        && matches!(
                            cap,
                            CapKind::ProcExec(_)
                                | CapKind::Declassify
                                | CapKind::Fs {
                                    mode: silex_ast::FsMode::ReadOnly,
                                    ..
                                }
                        );
                    if !root_service_cap {
                        dep.check_dependency_grant(name, cap, span, d);
                    }
                }
                if !self.dependencies[name].aliases.is_subset(&edge.aliases) {
                    invalid(span, d, "missing forwarded policy alias");
                }
            }
        }
        let mut done = BTreeSet::new();
        while done.len() < self.loaded_dependencies.len() {
            let n = done.len();
            for (key, (_, dep)) in &self.loaded_dependencies {
                if dep.dependencies.keys().all(|k| done.contains(k)) {
                    done.insert(key);
                }
            }
            if n == done.len() {
                invalid(span, d, "dependency cycle");
                return;
            }
        }
    }

    /// Discover the nearest `silex.toml` walking up from `source_path`.
    /// Returns `Some(BuildPolicy::default())` (fail-closed) when no manifest exists.
    pub fn discover_from_file(
        source_path: &Path,
        sources: &mut SourceMap,
        diags: &mut DiagBag,
    ) -> Option<(Self, Option<PathBuf>)> {
        Self::discover_with_reader(source_path, sources, diags, None, |p| fs::read_to_string(p))
    }

    pub fn discover_with_reader(
        source_path: &Path,
        sources: &mut SourceMap,
        diags: &mut DiagBag,
        display_name: Option<&str>,
        load_manifest: impl Fn(&Path) -> std::io::Result<String>,
    ) -> Option<(Self, Option<PathBuf>)> {
        let start_dir = if source_path.is_dir() {
            source_path.to_path_buf()
        } else {
            source_path.parent()?.to_path_buf()
        };

        // A direct entry point must not promote a vendored manifest to root.
        // Resolve aliases and relative paths (including an implicit cwd) first.
        let base = if start_dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            &start_dir
        };
        let Ok(real) = base.canonicalize() else {
            invalid(Span::dummy(), diags, "cannot resolve package directory");
            return None;
        };
        if real.ancestors().any(|a| {
            a.file_name()
                .is_some_and(|n| n.eq_ignore_ascii_case("vendor"))
                && a.parent().is_some_and(|p| p.join("silex.toml").is_file())
        }) {
            invalid(
                Span::dummy(),
                diags,
                "compile vendored sources through their enclosing root package",
            );
            return None;
        }
        for current in real.ancestors() {
            let candidate = current.join("silex.toml");
            match fs::symlink_metadata(&candidate) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Ok(meta) if meta.is_file() => (),
                _ => {
                    invalid(Span::dummy(), diags, "invalid root silex.toml");
                    return None;
                }
            }
            let Ok(content) = load_manifest(&candidate) else {
                diags.push(Diagnostic::error(
                    ErrorCode::E0506_INVALID_MANIFEST,
                    Span::dummy(),
                    "failed to read silex.toml",
                ));
                return None;
            };
            let display =
                display_name.map_or_else(|| candidate.display().to_string(), str::to_owned);
            let file_id = sources.add_file(display, content.clone());
            let policy = Self::parse(&content, file_id, diags)?;
            return Some((policy, Some(current.to_path_buf())));
        }
        Some((Self::default(), None))
    }

    /// Parse a root `silex.toml` document strictly.
    pub fn parse(content: &str, file_id: FileId, diags: &mut DiagBag) -> Option<Self> {
        Self::parse_document(content, file_id, diags, Document::Root, BTreeMap::new())
    }
    /// Discover edges before selection. Forwarded aliases have no value until
    /// the selected root parses the dependency with its explicit grants.
    pub fn workspace_index(content: &str, diags: &mut DiagBag) -> Option<Self> {
        Self::parse_document(
            content,
            FileId(0),
            diags,
            Document::WorkspaceIndex,
            BTreeMap::new(),
        )
    }
    /// M19 permits locking before full semantic admission. Keep workspace
    /// references fatal even when other vendor diagnostics are deferred.
    pub fn check_vendor_lock(content: &str, checks: &mut DiagBag, fatal: &mut DiagBag) {
        Self::parse_document(
            content,
            FileId(0),
            checks,
            Document::VendorLock(fatal),
            BTreeMap::new(),
        );
    }
    pub fn parse_dependency(content: &str, file_id: FileId, diags: &mut DiagBag) -> Option<Self> {
        Self::parse_document(content, file_id, diags, Document::Vendor, BTreeMap::new())
    }
    pub fn parse_forwarded(
        &self,
        key: &str,
        content: &str,
        id: FileId,
        d: &mut DiagBag,
    ) -> Option<Self> {
        let aliases = self.dependencies[key]
            .aliases
            .iter()
            .filter_map(|k| Some((k.clone(), self.policy_aliases.get(k)?.clone())))
            .collect();
        Self::parse_document(
            content,
            id,
            d,
            if matches!(self.dependencies[key].source, DepSource::Workspace(_)) {
                Document::WorkspaceDependency
            } else {
                Document::Vendor
            },
            aliases,
        )
    }
    fn parse_document(
        content: &str,
        file_id: FileId,
        diags: &mut DiagBag,
        mut mode: Document<'_>,
        mut aliases: BTreeMap<String, String>,
    ) -> Option<Self> {
        let vendored = matches!(
            mode,
            Document::Vendor | Document::VendorLock(_) | Document::WorkspaceDependency
        );
        let index = matches!(mode, Document::WorkspaceIndex);
        let duplicate_code = if index {
            ErrorCode::E0513_INVALID_WORKSPACE
        } else {
            ErrorCode::E0506_INVALID_MANIFEST
        };
        if workspace_members(content).is_some() {
            diags.push(Diagnostic::error(
                ErrorCode::E0513_INVALID_WORKSPACE,
                Span::dummy(),
                "expected a package manifest, found a virtual workspace",
            ));
            return None;
        }
        let mut edges: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
        let mut table = "";
        if content.starts_with('\u{feff}') {
            diags.push(Diagnostic::error(
                ErrorCode::E0506_INVALID_MANIFEST,
                Span::new(file_id, 0, 3),
                "silex.toml must not start with a UTF-8 BOM",
            ));
            return None;
        }

        let content = logical_lines(content);
        // Read aliases first so grant resolution is independent of table order.
        if !vendored {
            let mut active = false;
            for line in content.lines().map(str::trim) {
                if line.starts_with('[') {
                    active = line
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .is_some_and(|s| s.trim() == "policy_aliases");
                } else if active
                    && let Some((k, v)) = line.split_once('=')
                    && let Some(value) =
                        parse_toml_string(v.trim(), Span::new(file_id, 0, 0), diags)
                {
                    aliases.insert(k.trim().into(), value);
                }
            }
        }
        let mut policy = Self {
            policy_aliases: aliases,
            ..Self::default()
        };
        let mut section = Section::Root;
        let mut sections = BTreeSet::new();
        let mut keys = BTreeSet::new();
        let mut current_import: Option<RawFfiImport> = None;
        let mut offset: usize = 0;

        for raw_line in content.split_inclusive('\n') {
            let line_start = u32::try_from(offset).unwrap_or(u32::MAX);
            offset += raw_line.len();
            let line_end = u32::try_from(offset).unwrap_or(u32::MAX);
            let line_span = Span::new(file_id, line_start, line_end);

            let line = strip_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }

            if line.starts_with("[[") && line.ends_with("]]") {
                if let Some(raw) = current_import.take() {
                    finalize_ffi_import(raw, &mut policy, diags);
                }
                let name = line[2..line.len() - 2].trim();
                if name == "ffi_imports" && !vendored {
                    keys.clear();
                    section = Section::FfiImport;
                    current_import = Some(RawFfiImport {
                        span: line_span,
                        symbol: None,
                        caps: None,
                        params: Vec::new(),
                        ret: None,
                    });
                } else {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0506_INVALID_MANIFEST,
                        line_span,
                        format!("unknown array-of-tables section `[[{name}]]` in silex.toml"),
                    ));
                    section = Section::Unknown;
                }
                continue;
            }

            if line.starts_with('[') && line.ends_with(']') {
                if let Some(raw) = current_import.take() {
                    finalize_ffi_import(raw, &mut policy, diags);
                }
                let name = line[1..line.len() - 1].trim();
                keys.clear();
                if !sections.insert(name) {
                    diags.push(Diagnostic::error(
                        if name.starts_with("dependencies.") {
                            duplicate_code
                        } else {
                            ErrorCode::E0506_INVALID_MANIFEST
                        },
                        line_span,
                        format!("duplicate section `[{name}]` in silex.toml"),
                    ));
                    section = Section::Unknown;
                    continue;
                }
                section = match name {
                    "boot" if !vendored => Section::Boot,
                    "boot" => {
                        // Lock creation normally defers semantic errors. Reject privileged
                        // settings before a vendor snapshot can enter the lock.
                        let target = if let Document::VendorLock(fatal) = &mut mode {
                            &mut **fatal
                        } else {
                            &mut *diags
                        };
                        invalid(
                            line_span,
                            target,
                            "[boot] is restricted to the root package",
                        );
                        Section::Unknown
                    }
                    "build" if !vendored => Section::Build,
                    "config" if !vendored => Section::Config,
                    "policy_aliases" if !vendored => Section::Aliases,
                    "dependencies" => Section::Dependencies,
                    n if n.starts_with("dependencies.") => {
                        table = &n["dependencies.".len()..];
                        if index && edges.len() >= 256 {
                            diags.push(Diagnostic::error(
                                ErrorCode::E0513_INVALID_WORKSPACE,
                                line_span,
                                "too many workspace dependency edges",
                            ));
                            return None;
                        }
                        if edges.insert(table, vec![]).is_some() {
                            diags.push(Diagnostic::error(
                                duplicate_code,
                                line_span,
                                "duplicate dependency",
                            ));
                        }
                        Section::Edge
                    }
                    "package" => Section::Package,
                    "gpu" if !vendored => Section::Gpu,
                    "policy" => Section::Policy,
                    _ => {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0506_INVALID_MANIFEST,
                            line_span,
                            format!("unknown section `[{name}]` in silex.toml"),
                        ));
                        Section::Unknown
                    }
                };
                continue;
            }

            let Some((raw_key, raw_val)) = line.split_once('=') else {
                diags.push(Diagnostic::error(
                    ErrorCode::E0506_INVALID_MANIFEST,
                    line_span,
                    format!("expected `key = value` in silex.toml, found `{line}`"),
                ));
                continue;
            };
            let key = raw_key.trim();
            if !keys.insert(key) {
                diags.push(Diagnostic::error(
                    if section == Section::Dependencies {
                        duplicate_code
                    } else {
                        ErrorCode::E0506_INVALID_MANIFEST
                    },
                    line_span,
                    format!("duplicate key `{key}` in silex.toml"),
                ));
                continue;
            }
            let val = raw_val.trim();

            match section {
                Section::Config | Section::Aliases => {
                    if !valid_key(key) {
                        invalid(line_span, diags, "invalid configuration key");
                        continue;
                    }
                    if section == Section::Config {
                        use silex_ast::Literal;
                        let value = match val {
                            "true" | "false" => Some(Literal::Bool(val == "true")),
                            s if s.starts_with('"') => parse_toml_string(s, line_span, diags)
                                .map(|s| Literal::StaticStr(s.into_bytes())),
                            s if s.bytes().all(|b| b.is_ascii_digit()) => {
                                s.parse::<u64>().ok().map(|n| Literal::Int {
                                    value: n.into(),
                                    negative: false,
                                    suffix: Some(silex_ast::IntPrim::U64),
                                })
                            }
                            _ => None,
                        };
                        if let Some(value) = value {
                            policy.config.insert(key.into(), value);
                        } else {
                            diags.push(Diagnostic::error(
                                ErrorCode::E0512_INVALID_CONFIG,
                                line_span,
                                "expected string, u64 or bool",
                            ));
                        }
                    }
                }
                Section::Edge => edges.get_mut(table).unwrap().push((key, val)),
                Section::Dependencies => {
                    let fields = if let Some(body) =
                        val.strip_prefix('{').and_then(|s| s.strip_suffix('}'))
                    {
                        inline_fields(body)
                    } else {
                        Some(vec![("path", val)])
                    };
                    if index && edges.len() >= 256 {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0513_INVALID_WORKSPACE,
                            line_span,
                            "too many workspace dependency edges",
                        ));
                        return None;
                    }
                    if let Some(fields) = fields {
                        if edges.insert(key, fields).is_some() {
                            diags.push(Diagnostic::error(
                                duplicate_code,
                                line_span,
                                "duplicate dependency",
                            ));
                        }
                    } else {
                        invalid(line_span, diags, "invalid or duplicate dependency");
                    }
                }
                Section::Boot => match key {
                    "mmio" => {
                        policy.boot_mmio = boot_regions(val);
                        if policy.boot_mmio.is_none() {
                            invalid(
                                line_span,
                                diags,
                                "expected an array of { base, size } tables",
                            );
                        }
                    }
                    "dma_shared_bytes" => {
                        policy.dma_shared_bytes = boot_number(val);
                        if policy.dma_shared_bytes.is_none() {
                            invalid(line_span, diags, "expected DMA byte count");
                        }
                    }
                    _ => invalid(line_span, diags, "unknown boot setting"),
                },
                Section::Build if key == "cpu_profile" => {
                    if let Some(name) = parse_toml_string(val, line_span, diags) {
                        match name.parse() {
                            Ok(profile) => policy.cpu_profile = Some(profile),
                            Err(e) => diags.push(Diagnostic::error(
                                ErrorCode::E0604_UNSUPPORTED_TARGET,
                                line_span,
                                e,
                            )),
                        }
                    }
                }
                Section::Build => invalid(line_span, diags, "unknown build setting"),
                Section::Package => match key {
                    "name" => {
                        if let Some(s) = parse_toml_string(val, line_span, diags) {
                            if valid_package_name(&s) {
                                policy.package_name = Some(s);
                            } else {
                                diags.push(Diagnostic::error(
                                    ErrorCode::E0509_INVALID_CAP_POLICY,
                                    line_span,
                                    "invalid package name: expected ASCII letters, digits, underscores or hyphens",
                                ));
                            }
                        }
                    }
                    "version" => {
                        if let Some(s) = parse_toml_string(val, line_span, diags) {
                            policy.package_version = Some(s);
                        }
                    }
                    _ => {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0506_INVALID_MANIFEST,
                            line_span,
                            format!("unknown key `{key}` in `[package]`"),
                        ));
                    }
                },
                Section::Root => diags.push(Diagnostic::error(
                    ErrorCode::E0506_INVALID_MANIFEST,
                    line_span,
                    format!("key `{key}` outside a section in silex.toml"),
                )),
                Section::Gpu => match val.parse::<u64>() {
                    Ok(n)
                        if n <= 96 * 1024
                            && key == "max_shared_bytes"
                            && policy.max_shared_bytes.is_none() =>
                    {
                        policy.max_shared_bytes = Some(n);
                    }
                    _ => diags.push(Diagnostic::error(
                        ErrorCode::E0238_GPU_SHARED_BUDGET,
                        line_span,
                        "expected one max_shared_bytes up to 98304",
                    )),
                },
                Section::Policy => match key {
                    "capabilities" => {
                        if let Some(items) = parse_toml_string_array(val, line_span, diags) {
                            for item in items {
                                if let Some(cap) = resolve_grant(&item, &policy.policy_aliases) {
                                    if vendored && matches!(cap, CapKind::Sandbox | CapKind::Stdio)
                                    {
                                        diags.push(
                                            Diagnostic::error(
                                                ErrorCode::E0503_MANIFEST_CAP_DENIED,
                                                line_span,
                                                "Sandbox or Stdio is restricted to the root manifest",
                                            )
                                            .with_required_capability(cap.as_str()),
                                        );
                                    } else {
                                        policy.capabilities.insert(cap);
                                    }
                                } else if !(index && item.contains('@')) {
                                    diags.push(Diagnostic::error(
                                        policy_error(&item),
                                        line_span,
                                        format!("unknown capability `{item}` in silex.toml"),
                                    ));
                                }
                            }
                        }
                    }
                    "trusted_ffi_files" if !vendored => {
                        if let Some(items) = parse_toml_string_array(val, line_span, diags) {
                            for item in items {
                                if let Some(norm) = normalize_relative_path(&item) {
                                    policy.trusted_ffi_files.insert(norm);
                                } else {
                                    diags.push(Diagnostic::error(
                                        ErrorCode::E0506_INVALID_MANIFEST,
                                        line_span,
                                        format!(
                                            "`trusted_ffi_files` entry `{item}` must be a clean relative path without `..` or root prefix"
                                        ),
                                    ));
                                }
                            }
                        }
                    }
                    _ => {
                        diags.push(Diagnostic::error(
                            ErrorCode::E0506_INVALID_MANIFEST,
                            line_span,
                            format!("unknown key `{key}` in `[policy]`"),
                        ));
                    }
                },
                Section::FfiImport => {
                    if let Some(raw) = current_import.as_mut() {
                        match key {
                            "symbol" => {
                                raw.symbol = parse_toml_string(val, line_span, diags);
                            }
                            "caps" => {
                                if let Some(items) = parse_toml_string_array(val, line_span, diags)
                                {
                                    let mut caps = Vec::with_capacity(items.len());
                                    for item in items {
                                        if let Some(cap) =
                                            resolve_grant(&item, &policy.policy_aliases)
                                        {
                                            caps.push(cap);
                                        } else {
                                            diags.push(Diagnostic::error(
                                                policy_error(&item),
                                                line_span,
                                                format!(
                                                    "unknown capability `{item}` in `[[ffi_imports]]`"
                                                ),
                                            ));
                                        }
                                    }
                                    raw.caps = Some(caps);
                                }
                            }
                            "params" => {
                                if let Some(items) = parse_toml_string_array(val, line_span, diags)
                                {
                                    raw.params = items;
                                }
                            }
                            "ret" => {
                                raw.ret = parse_toml_string(val, line_span, diags);
                            }
                            _ => {
                                diags.push(Diagnostic::error(
                                    ErrorCode::E0506_INVALID_MANIFEST,
                                    line_span,
                                    format!("unknown key `{key}` in `[[ffi_imports]]`"),
                                ));
                            }
                        }
                    }
                }
                Section::Unknown => {}
            }
        }

        if let Some(raw) = current_import.take() {
            finalize_ffi_import(raw, &mut policy, diags);
        }

        let span = Span::new(file_id, 0, 0);
        let mut names = BTreeSet::new();
        let mut paths = BTreeSet::new();
        for (name, fields) in edges {
            let mut spec = DependencySpec::default();
            let mut seen = BTreeSet::new();
            for (key, value) in fields {
                if !seen.insert(key) {
                    invalid(span, diags, "duplicate dependency field");
                }
                match key {
                    "path" if !seen.contains("workspace") => {
                        spec.source = DepSource::Vendor(
                            parse_toml_string(value, span, diags).unwrap_or_default(),
                        );
                    }
                    "workspace" if matches!(mode, Document::Vendor | Document::VendorLock(_)) => {
                        let target = if let Document::VendorLock(fatal) = &mut mode {
                            &mut **fatal
                        } else {
                            &mut *diags
                        };
                        invalid(span, target, "vendored dependency cannot use workspace");
                    }
                    "workspace" if value == "true" && !seen.contains("path") => {
                        spec.source = DepSource::Workspace(name.to_owned());
                    }
                    "aliases" => {
                        for alias in parse_toml_string_array(value, span, diags).unwrap_or_default()
                        {
                            if (!index && !policy.policy_aliases.contains_key(&alias))
                                || !spec.aliases.insert(alias)
                            {
                                invalid(span, diags, "unknown or duplicate forwarded alias");
                            }
                        }
                    }
                    "capabilities" => {
                        for item in parse_toml_string_array(value, span, diags).unwrap_or_default()
                        {
                            if let Some(k) = resolve_grant(&item, &policy.policy_aliases) {
                                if matches!(k, CapKind::Sandbox | CapKind::Stdio) {
                                    diags.push(Diagnostic::error(
                                        ErrorCode::E0503_MANIFEST_CAP_DENIED,
                                        span,
                                        "Sandbox or Stdio is allowed only in the root package",
                                    ));
                                } else {
                                    spec.capabilities.insert(k);
                                }
                            } else if !(index && item.contains('@')) {
                                let code = if malformed_fs_root(&item) {
                                    ErrorCode::E0503_MANIFEST_CAP_DENIED
                                } else {
                                    ErrorCode::E0506_INVALID_MANIFEST
                                };
                                diags.push(Diagnostic::error(
                                    code,
                                    span,
                                    "invalid dependency capability",
                                ));
                            }
                        }
                    }
                    _ => invalid(span, diags, "unknown or forbidden dependency field"),
                }
            }
            if !valid_dependency(name, &spec)
                || !names.insert(name.to_ascii_lowercase())
                || !paths.insert(spec.source.identity().to_ascii_lowercase())
            {
                invalid(
                    span,
                    diags,
                    "invalid or colliding dependency key or vendor path",
                );
            }
            policy.dependencies.insert(name.to_owned(), spec);
        }
        policy.check_import_grants(Span::new(file_id, 0, 0), diags);
        if diags.has_errors() {
            None
        } else {
            Some(policy)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Boot,
    Build,
    Gpu,
    Config,
    Aliases,
    Dependencies,
    Edge,
    Root,
    Package,
    Policy,
    FfiImport,
    Unknown,
}

struct RawFfiImport {
    span: Span,
    symbol: Option<String>,
    caps: Option<Vec<CapKind>>,
    params: Vec<String>,
    ret: Option<String>,
}

fn finalize_ffi_import(raw: RawFfiImport, policy: &mut BuildPolicy, diags: &mut DiagBag) {
    let Some(symbol) = raw.symbol else {
        diags.push(Diagnostic::error(
            ErrorCode::E0506_INVALID_MANIFEST,
            raw.span,
            "`[[ffi_imports]]` entry is missing required `symbol` field",
        ));
        return;
    };
    if symbol.is_empty() {
        diags.push(Diagnostic::error(
            ErrorCode::E0506_INVALID_MANIFEST,
            raw.span,
            "`[[ffi_imports]]` `symbol` must not be empty",
        ));
        return;
    }
    if policy
        .ffi_imports
        .iter()
        .any(|entry| entry.symbol == symbol)
    {
        diags.push(Diagnostic::error(
            ErrorCode::E0505_FFI_SYMBOL_COLLISION,
            raw.span,
            format!("duplicate FFI authorization for {symbol}"),
        ));
        return;
    }
    let caps = raw.caps.unwrap_or_else(|| vec![CapKind::Unsafe]);
    policy.ffi_imports.push(FfiImportPolicy {
        symbol,
        caps,
        params: raw.params,
        ret: raw.ret,
    });
}

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}
fn resolve_grant(item: &str, aliases: &BTreeMap<String, String>) -> Option<CapKind> {
    if let Some(cap) = parse_cap_kind(item) {
        return Some(cap);
    }
    for (prefix, suffix) in [
        ("Fs[ReadOnly, ", "]"),
        ("Fs[ReadWrite, ", "]"),
        ("Net[Listen(", ")]"),
        ("Net[AllowHost(", ")]"),
    ] {
        if let Some(key) = item
            .strip_prefix(prefix)
            .and_then(|s| s.strip_prefix('@'))
            .and_then(|s| s.strip_suffix(suffix))
        {
            let value = aliases.get(key)?;
            return if prefix.starts_with("Fs") {
                parse_cap_kind(&format!("{prefix}Root(\"{value}\")]"))
            } else {
                parse_cap_kind(&format!("{prefix}\"{value}\"{suffix}"))
            };
        }
    }
    None
}
// Keep byte offsets stable while joining array continuations and removing comments.
fn logical_lines(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    let mut depth = 0usize;
    for raw in content.split_inclusive('\n') {
        let line = strip_comment(raw.trim_end_matches('\n'));
        let mut quoted = false;
        let mut escape = false;
        for ch in line.chars() {
            if escape {
                escape = false;
            } else if quoted && ch == '\\' {
                escape = true;
            } else if ch == '"' {
                quoted = !quoted;
            } else if !quoted {
                match ch {
                    '[' => depth += 1,
                    ']' => depth = depth.saturating_sub(1),
                    _ => {}
                }
            }
        }
        out.push_str(line);
        let newline = usize::from(raw.ends_with('\n') && (depth == 0 || quoted));
        out.extend(std::iter::repeat_n(' ', raw.len() - line.len() - newline));
        if newline != 0 {
            out.push('\n');
        }
    }
    out
}
fn strip_comment(line: &str) -> &str {
    let mut in_str = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else if ch == '"' {
            in_str = true;
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

pub fn valid_package_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn parse_toml_string(raw: &str, span: Span, diags: &mut DiagBag) -> Option<String> {
    if !raw.starts_with('"') || !raw.ends_with('"') || raw.len() < 2 {
        diags.push(Diagnostic::error(
            ErrorCode::E0506_INVALID_MANIFEST,
            span,
            format!("expected double-quoted string in silex.toml, found `{raw}`"),
        ));
        return None;
    }
    let inner = &raw[1..raw.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                _ => {
                    diags.push(Diagnostic::error(
                        ErrorCode::E0506_INVALID_MANIFEST,
                        span,
                        "invalid escape sequence in silex.toml string",
                    ));
                    return None;
                }
            }
        } else if ch == '"' {
            invalid(span, diags, "unexpected quote");
            return None;
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

fn parse_toml_string_array(raw: &str, span: Span, diags: &mut DiagBag) -> Option<Vec<String>> {
    if !raw.starts_with('[') || !raw.ends_with(']') {
        diags.push(Diagnostic::error(
            ErrorCode::E0506_INVALID_MANIFEST,
            span,
            format!("expected array `[...]` in silex.toml, found `{raw}`"),
        ));
        return None;
    }
    let inner = raw[1..raw.len() - 1].trim();
    if inner.is_empty() {
        return Some(Vec::new());
    }
    let mut items = Vec::new();
    let mut start = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for (idx, ch) in inner.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else if ch == '"' {
            in_str = true;
        } else if ch == ',' {
            let elem = inner[start..idx].trim();
            items.push(parse_toml_string(elem, span, diags)?);
            start = idx + 1;
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        items.push(parse_toml_string(tail, span, diags)?);
    }
    Some(items)
}

fn malformed_fs_root(item: &str) -> bool {
    ["Fs[ReadOnly, Root(", "Fs[ReadWrite, Root("]
        .iter()
        .any(|prefix| item.starts_with(prefix))
}

fn policy_error(item: &str) -> ErrorCode {
    if item.contains('@') {
        return ErrorCode::E0506_INVALID_MANIFEST;
    }
    if item.starts_with("Net[Listen(") {
        return ErrorCode::E0511_NET_CAP_MISMATCH;
    }
    if malformed_fs_root(item) {
        return ErrorCode::E0503_MANIFEST_CAP_DENIED;
    }
    if matches!(item, "Fs" | "Proc") || item.contains(['[', ']']) || item.trim() != item {
        ErrorCode::E0509_INVALID_CAP_POLICY
    } else {
        // Preserve the shipped diagnostic for an unknown capability name.
        ErrorCode::E0506_INVALID_MANIFEST
    }
}

pub fn parse_cap_kind(name: &str) -> Option<CapKind> {
    CapKind::parse(name)
}

/// Normalize a relative POSIX-style path, rejecting absolute paths and `..` traversal.
pub fn normalize_relative_path(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.contains('\\') {
        return None;
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return None;
    }
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => parts.push(seg.to_str()?),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

fn invalid(span: Span, d: &mut DiagBag, message: &str) {
    d.push(Diagnostic::error(
        ErrorCode::E0506_INVALID_MANIFEST,
        span,
        message,
    ));
}

/// Parse boot window sizes and addresses without signed conversions.
pub fn boot_number(s: &str) -> Option<u64> {
    let (digits, radix) = s.strip_prefix("0x").map_or((s, 10), |v| (v, 16));
    if digits
        .split('_')
        .any(|part| part.is_empty() || !part.chars().all(|c| c.is_digit(radix)))
    {
        return None;
    }
    u64::from_str_radix(&digits.replace('_', ""), radix).ok()
}

fn boot_regions(s: &str) -> Option<Vec<(u64, u64)>> {
    let mut rest = s.strip_prefix('[')?.strip_suffix(']')?.trim();
    let mut regions = Vec::new();
    while !rest.is_empty() {
        let (body, tail) = rest.strip_prefix('{')?.split_once('}')?;
        let mut base = None;
        let mut size = None;
        for (key, value) in inline_fields(body)? {
            match key {
                "base" if base.is_none() => base = Some(boot_number(value)?),
                "size" if size.is_none() => size = Some(boot_number(value)?),
                _ => return None,
            }
        }
        regions.push((base?, size?));
        rest = tail.trim();
        if !rest.is_empty() {
            rest = rest.strip_prefix(',')?.trim();
        }
    }
    Some(regions)
}

// Keep commas in capability arrays and quoted path names.
fn inline_fields(body: &str) -> Option<Vec<(&str, &str)>> {
    let mut quoted = false;
    let mut escaped = false;
    let mut array = false;
    let mut fields = Vec::new();
    let mut start = 0;
    for (i, c) in body.char_indices().chain([(body.len(), ',')]) {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            '[' if !quoted => array = true,
            ']' if !quoted => array = false,
            ',' if !quoted && !array => {
                let (k, v) = body[start..i].split_once('=')?;
                fields.push((k.trim(), v.trim()));
                start = i + 1;
            }
            _ => {}
        }
    }
    (!quoted && !array).then_some(fields)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_policy() {
        let toml = r#"
[package]
name = "dynamo_confidential"
version = "0.1.0"

[policy]
capabilities = ["Crypto", "Declassify"]
trusted_ffi_files = ["src/ffi_crypto.sx"]

[[ffi_imports]]
symbol = "ct_eq_bytes"
caps = ["Crypto"]
params = ["let Slice[u8]@enclave", "let Slice[u8]@enclave"]
ret = "bool@host"
"#;
        let mut diags = DiagBag::new();
        let policy = BuildPolicy::parse(toml, FileId(0), &mut diags).expect("valid policy");
        assert!(!diags.has_errors());
        assert_eq!(policy.package_name.as_deref(), Some("dynamo_confidential"));
        assert!(policy.capabilities.contains(&CapKind::Crypto));
        assert!(policy.capabilities.contains(&CapKind::Declassify));
        assert!(policy.trusted_ffi_files.contains("src/ffi_crypto.sx"));
        assert_eq!(policy.ffi_imports.len(), 1);
        assert_eq!(policy.ffi_imports[0].symbol, "ct_eq_bytes");
    }

    #[test]
    fn invalid_dependencies() {
        for entry in [
            r#"x="vendor/..""#,
            r#"x="vendor/a/b""#,
            r#"x="/vendor/a""#,
            r#"x="vendor/.""#,
            r#"x="other/x""#,
            r#"x="vendor/""#,
            r#"Core="vendor/c""#,
            r#"a-b="vendor/c""#,
            r#"0a="vendor/c""#,
            r#"x={path="vendor/a",foo=[]}"#,
            r#"x={path="vendor/a",capabilities=["Bogus"]}"#,
            "x=\"vendor/a\"\nX=\"vendor/b\"",
            "x=\"vendor/a\"\ny=\"vendor/A\"",
            "x=\"vendor/a\"\n[dependencies.x]\npath=\"vendor/a\"",
        ] {
            let mut d = DiagBag::new();
            assert!(
                BuildPolicy::parse(&format!("[dependencies]\n{entry}"), FileId(0), &mut d)
                    .is_none(),
                "{entry}"
            );
            assert_eq!(d.items()[0].code, ErrorCode::E0506_INVALID_MANIFEST);
        }
    }
    #[test]
    fn rejects_parent_traversal_in_trusted_ffi() {
        let toml = r#"
[policy]
trusted_ffi_files = ["../escape.sx"]
"#;
        let mut diags = DiagBag::new();
        assert!(BuildPolicy::parse(toml, FileId(0), &mut diags).is_none());
        assert_eq!(diags.items()[0].code, ErrorCode::E0506_INVALID_MANIFEST);
    }
}
