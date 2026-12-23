//! Certifies operation and import authorization for silexc output only.
//! Hosts must enforce authority for untrusted third-party WASM.
//! Check the linked module's framing and ABI. Instruction validation belongs to the VM.
use silex_ir::{IrProgram, IrType, Linkage};
use silex_typeck::intrinsics::IntrinsicKind as K;
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub type Signature = (Vec<u8>, Vec<u8>);
pub type Exports = BTreeMap<String, Signature>;
type Result<T> = std::result::Result<T, &'static str>;

pub fn expected_exports(ir: &IrProgram) -> Exports {
    // LLVM legalizes narrow integer arguments and results to i32, including
    // pointers and the hidden result pointer already present in Silex IR.
    let val = |t: IrType| if t.bits() == 64 { 0x7e } else { 0x7f };
    ir.functions
        .iter()
        .filter(|f| f.linkage == Linkage::ExportC)
        .map(|f| {
            (
                f.name.clone(),
                (
                    f.params.iter().map(|p| val(p.ty)).collect(),
                    f.ret.into_iter().map(val).collect(),
                ),
            )
        })
        .collect()
}

pub type Imports = BTreeSet<&'static str>;
type Ops = HashSet<(K, Option<String>)>;

fn lowered_ops(f: &silex_ir::IrFunction) -> Ops {
    use silex_ir::IrInst;
    f.blocks
        .iter()
        .flat_map(|b| &b.insts)
        .filter_map(|i| match &i.kind {
            IrInst::WasiClockTimeGet(..) => Some((K::WasiClockTimeGet, None)),
            IrInst::WasiRandomGet(..) => Some((K::WasiRandomGet, None)),
            IrInst::WasiFdRead(..) => Some((K::WasiFdRead, None)),
            IrInst::WasiFdWrite(..) => Some((K::WasiFdWrite, None)),
            IrInst::WasiPathOpenRo(.., root) => Some((K::WasiPathOpenRo, Some(root.clone()))),
            IrInst::WasiPathOpenCreate(.., root) => {
                Some((K::WasiPathOpenCreate, Some(root.clone())))
            }
            IrInst::WasiFdReadHandle(.., root) => Some((K::WasiFdReadHandle, Some(root.clone()))),
            IrInst::WasiFdWriteHandle(.., root) => Some((K::WasiFdWriteHandle, Some(root.clone()))),
            IrInst::WasiFdClose(.., root) => Some((K::WasiFdClose, Some(root.clone()))),
            _ => None,
        })
        .collect()
}
fn imports(ops: Ops) -> Imports {
    let mut names = Imports::new();
    for (k, root) in ops {
        let name = match k {
            K::WasiClockTimeGet => "clock_time_get",
            K::WasiRandomGet => "random_get",
            K::WasiFdRead | K::WasiFdReadHandle => "fd_read",
            K::WasiFdWrite | K::WasiFdWriteHandle => "fd_write",
            K::WasiPathOpenRo | K::WasiPathOpenCreate => {
                if root.as_deref().is_some_and(|r| r != "/") {
                    names.extend(["fd_prestat_get", "fd_prestat_dir_name"]);
                }
                names.insert("fd_close");
                "path_open"
            }
            K::WasiFdClose => "fd_close",
            _ => unreachable!(),
        };
        names.insert(name);
    }
    names
}
pub(crate) fn lowered_imports(ir: &IrProgram) -> Imports {
    imports(ir.functions.iter().flat_map(lowered_ops).collect())
}

/// Reject the whole unit before collapsing distinct operations into shared imports.
pub fn allowed_imports(p: &silex_typeck::TypedProgram, ir: &IrProgram) -> Imports {
    authorized_imports(p, ir).unwrap_or_default()
}

pub(super) fn authorized_imports(
    p: &silex_typeck::TypedProgram,
    ir: &IrProgram,
) -> Option<Imports> {
    let admitted = admitted_ops(p, ir);
    let mut ops = Ops::new();
    for (index, f) in ir.functions.iter().enumerate() {
        let lowered = lowered_ops(f);
        if lowered.is_empty() {
            continue;
        }
        // Lowering places extern declarations before the monomorphized bodies.
        let mono_index = index.checked_sub(p.extern_fns.len())?;
        if !lowered.is_subset(admitted.get(mono_index)?) {
            return None;
        }
        ops.extend(lowered);
    }
    Some(imports(ops))
}

fn admitted_ops(p: &silex_typeck::TypedProgram, ir: &IrProgram) -> Vec<Ops> {
    use silex_typeck::{
        hir::{Callee, HirExprKind},
        types::{CapPolicyId, Ty},
    };
    let mut admitted = Vec::new();
    let mut denied = HashSet::new();
    if p.target_layout.triple != "wasm32-wasip1" || p.target_layout != ir.target_layout {
        return admitted;
    }
    for f in &p.mono_fns {
        let mut ops = Ops::new();
        f.body.visit(&mut |e| {
            let HirExprKind::Call {
                callee: Callee::Intrinsic(k),
                args,
            } = &e.kind
            else {
                return;
            };
            let id = match k {
                K::WasiClockTimeGet => CapPolicyId::CLOCK,
                K::WasiRandomGet => CapPolicyId::RNG,
                K::WasiFdRead | K::WasiFdReadHandle | K::WasiFdClose | K::WasiPathOpenRo => {
                    CapPolicyId::FS_READ
                }
                K::WasiFdWrite | K::WasiFdWriteHandle | K::WasiPathOpenCreate => {
                    CapPolicyId::FS_WRITE
                }
                _ => return,
            };
            let cap = p.policies.resolve(id);
            let Some(Ty::Cap(actual)) = args.first().map(|a| &a.expr.ty.ty) else {
                denied.insert(*k);
                return;
            };
            let arg = p.policies.resolve(*actual);
            let cap = k.wasi_requirement(cap, arg);
            let grants = |g: &silex_ast::CapKind| cap.wasi_allows(g) && arg.wasi_allows(g);
            if cap.wasi_allows(arg)
                && std::iter::once(&f.defining_package)
                    .chain(&f.impl_package)
                    .all(|owner| {
                        p.package_policies
                            .get(owner)
                            .is_some_and(|policy| policy.capabilities.iter().any(grants))
                            && match owner {
                                silex_typeck::PackageId::Dep { key, .. } => p
                                    .package_policies
                                    .get(&silex_typeck::PackageId::Root)
                                    .and_then(|root| root.dependencies.get(key))
                                    .is_some_and(|d| d.capabilities.iter().any(grants)),
                                _ => true,
                            }
                    })
            {
                let root = match (k, arg) {
                    (
                        K::WasiFdReadHandle | K::WasiFdWriteHandle | K::WasiFdClose,
                        silex_ast::CapKind::Fs { root, .. },
                    ) => {
                        let handle = args.get(1).map(|a| &a.expr.ty.ty);
                        if !matches!(handle, Some(Ty::WasiFd(fd_root)) if fd_root == root) {
                            denied.insert(*k);
                            return;
                        }
                        Some(root.clone())
                    }
                    (
                        K::WasiPathOpenRo | K::WasiPathOpenCreate,
                        silex_ast::CapKind::Fs { root, .. },
                    ) => {
                        if !matches!(
                            &e.ty.ty,
                            Ty::Result { ok, .. }
                                if matches!(ok.as_ref(), Ty::WasiFd(fd_root) if fd_root == root)
                        ) {
                            denied.insert(*k);
                            return;
                        }
                        Some(root.clone())
                    }
                    _ => None,
                };
                ops.insert((*k, root));
            } else {
                denied.insert(*k);
            }
        });
        admitted.push(ops);
    }
    for ops in &mut admitted {
        ops.retain(|(k, _)| !denied.contains(k));
    }
    admitted
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n).ok_or("truncated WASM")?;
        self.0 = tail;
        Ok(head)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn uint(&mut self) -> Result<u32> {
        let mut n = 0;
        for shift in (0..=28).step_by(7) {
            let b = self.byte()?;
            if shift == 28 && b & 0xf0 != 0 {
                return Err("invalid u32 LEB128");
            }
            n |= u32::from(b & 127) << shift;
            if b < 128 {
                return Ok(n);
            }
        }
        Err("unterminated LEB128")
    }
    fn blob(&mut self) -> Result<&'a [u8]> {
        let n = self.uint()?;
        self.take(n as usize)
    }
    fn name(&mut self) -> Result<&'a str> {
        std::str::from_utf8(self.blob()?).map_err(|_| "invalid UTF-8 name")
    }
    fn limits(&mut self, ceiling: u32) -> Result<()> {
        let flags = self.byte()?;
        let min = self.uint()?;
        if flags > 1 || min > ceiling || flags == 1 && !(min..=ceiling).contains(&self.uint()?) {
            return Err("invalid WASM limits");
        }
        Ok(())
    }
    // The static wasm32 linker emits i32.const for addresses and stack globals.
    fn address(&mut self) -> Result<()> {
        if self.byte()? != 0x41 {
            return Err("expected i32.const");
        }
        for i in 0..5 {
            let byte = self.byte()?;
            if i == 4 && !matches!(byte,0..=7 | 0x78..=0x7f) {
                return Err("invalid signed i32 LEB128");
            }
            if byte < 128 {
                break;
            }
        }
        if self.byte()? != 0x0b {
            return Err("invalid initializer");
        }
        Ok(())
    }
    fn code(&mut self) -> Result<()> {
        let mut body = Reader(self.blob()?);
        for _ in 0..body.uint()? {
            body.uint()?;
            if !matches!(body.byte()?, 0x7c..=0x7f) {
                return Err("invalid local type");
            }
        }
        if body.0.last() != Some(&0x0b) {
            return Err("unterminated function body");
        }
        Ok(())
    }
    fn values(&mut self) -> Result<Vec<u8>> {
        let bytes = self.blob()?;
        if !bytes.iter().all(|v| matches!(v, 0x7c..=0x7f)) {
            return Err("invalid value type");
        }
        Ok(bytes.to_vec())
    }
}

pub fn verify_wasm_module(bytes: &[u8], expected: &Exports) -> Result<()> {
    verify_with_imports(bytes, expected, &Imports::new())
}

pub(crate) fn verify_with_imports(
    bytes: &[u8],
    expected: &Exports,
    allowed: &Imports,
) -> Result<()> {
    if expected.is_empty() {
        return Err("WASM requires an export C function");
    }
    let mut input = Reader(bytes);
    if input.take(8)? != b"\0asm\x01\0\0\0" {
        return Err("invalid WASM header");
    }
    let mut types = Vec::new();
    let mut functions = Vec::new();
    let mut imports = BTreeSet::new();
    let mut total = 0u32;
    let mut names = BTreeSet::new();
    let mut found = 0;
    let mut last = None;
    let mut code_count = 0;
    let mut memory = false;
    let mut data_count = None;
    let mut segments = 0;
    while !input.0.is_empty() {
        let id = input.byte()?;
        let mut section = Reader(input.blob()?);
        if id == 0 {
            let name = section.name()?;
            if name == "linking" || name.starts_with("reloc.") {
                return Err("relocatable WASM object");
            }
            continue;
        }
        let rank = [1, 2, 3, 4, 5, 6, 7, 8, 9, 12, 10, 11]
            .iter()
            .position(|&n| n == id)
            .ok_or("unknown WASM section")?;
        if last.is_some_and(|n| n >= rank) {
            return Err("duplicate or unordered section");
        }
        last = Some(rank);
        match id {
            1 => {
                for _ in 0..section.uint()? {
                    if section.byte()? != 0x60 {
                        return Err("invalid function type");
                    }
                    types.push((section.values()?, section.values()?));
                }
            }
            2 => {
                let count = section.uint()?;
                if count != 0 && allowed.is_empty() {
                    return Err("WASM imports are forbidden");
                }
                for _ in 0..count {
                    let module = section.name()?;
                    let name = section.name()?;
                    if section.byte()? != 0 {
                        return Err("non-function WASM import");
                    }
                    if !imports.insert((module, name)) {
                        return Err("duplicate WASM import");
                    }
                    if module != "wasi_snapshot_preview1" || !allowed.contains(name) {
                        return Err("unauthorized WASM import");
                    }
                    let params: &[u8] = match name {
                        "clock_time_get" => &[0x7f, 0x7e, 0x7f],
                        "fd_prestat_dir_name" => &[0x7f; 3],
                        "fd_prestat_get" | "random_get" => &[0x7f, 0x7f],
                        "path_open" => &[0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7e, 0x7f, 0x7f],
                        "fd_close" => &[0x7f],
                        "fd_read" | "fd_write" => &[0x7f; 4],
                        _ => return Err("unknown WASI import"),
                    };
                    let (args, returns) = types
                        .get(section.uint()? as usize)
                        .ok_or("invalid import type index")?;
                    if args != params || returns != &[0x7f] {
                        return Err("invalid WASI signature");
                    }
                }
                total = u32::try_from(imports.len()).map_err(|_| "too many imports")?;
            }
            3 => {
                let count = section.uint()?;
                total = total.checked_add(count).ok_or("function index overflow")?;
                for _ in 0..count {
                    let idx = section.uint()? as usize;
                    if idx >= types.len() {
                        return Err("invalid type index");
                    }
                    functions.push(idx);
                }
            }
            4 => {
                for _ in 0..section.uint()? {
                    if section.byte()? != 0x70 {
                        return Err("unsupported table type");
                    }
                    section.limits(u32::MAX)?;
                }
            }
            5 => {
                let count = section.uint()?;
                if count > 1 {
                    return Err("multiple memories");
                }
                memory = count == 1;
                if memory {
                    section.limits(65536)?;
                }
            }
            6 => {
                for _ in 0..section.uint()? {
                    if section.byte()? != 0x7f || section.byte()? > 1 {
                        return Err("unsupported global");
                    }
                    section.address()?;
                }
            }
            7 => {
                for _ in 0..section.uint()? {
                    let name = section.name()?;
                    if !names.insert(name) {
                        return Err("duplicate export");
                    }
                    let kind = section.byte()?;
                    let idx = section.uint()? as usize;
                    if memory
                        && kind == 2
                        && name == "memory"
                        && idx == 0
                        && !expected.contains_key(name)
                    {
                        continue;
                    }
                    if kind != 0 {
                        return Err("unexpected non-function export");
                    }
                    let defined = idx.checked_sub(imports.len()).ok_or("re-exported import")?;
                    let sig = functions.get(defined).ok_or("invalid function index")?;
                    if expected.get(name) != Some(&types[*sig]) {
                        return Err("unexpected export or signature mismatch");
                    }
                    found += 1;
                }
            }
            8 => return Err("WASM start section forbidden"),
            9 => {
                for _ in 0..section.uint()? {
                    if section.uint()? != 0 {
                        return Err("unsupported element segment");
                    }
                    section.address()?;
                    for _ in 0..section.uint()? {
                        if section.uint()? >= total {
                            return Err("invalid element function");
                        }
                    }
                }
            }
            12 => data_count = Some(section.uint()?),
            10 => {
                code_count = section.uint()?;
                for _ in 0..code_count {
                    section.code()?;
                }
            }
            11 => {
                segments = section.uint()?;
                for _ in 0..segments {
                    match section.uint()? {
                        0 if memory => section.address()?,
                        1 => (),
                        2 if memory && section.uint()? == 0 => section.address()?,
                        _ => return Err("invalid data segment"),
                    }
                    section.blob()?;
                }
            }
            _ => return Err("unsupported section"),
        }
        if !section.0.is_empty() {
            return Err("trailing section bytes");
        }
    }
    if code_count as usize != functions.len() || data_count.is_some_and(|n| n != segments) {
        return Err("inconsistent code or data count");
    }
    if found != expected.len() {
        return Err("missing function export");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const CLOCK: &str = "clock_time_get";
    const RANDOM: &str = "random_get";
    const MODULE: &str = "wasi_snapshot_preview1";

    // All lengths and indices in these fixtures fit one LEB byte.
    fn blob(out: &mut Vec<u8>, data: &[u8]) {
        assert!(data.len() < 128);
        out.push(u8::try_from(data.len()).unwrap());
        out.extend(data);
    }
    fn section(out: &mut Vec<u8>, id: u8, data: &[u8]) {
        out.push(id);
        blob(out, data);
    }
    fn module(imports: &[(&str, &str, u8, u8)], export: u8, element: u8, start: bool) -> Vec<u8> {
        let mut m = b"\0asm\x01\0\0\0".to_vec();
        section(
            &mut m,
            1,
            &[
                7, 0x60, 3, 127, 126, 127, 1, 127, 0x60, 2, 127, 127, 1, 127, 0x60, 0, 0, 0x60, 1,
                127, 0, 0x60, 4, 127, 127, 127, 127, 1, 127, 0x60, 9, 127, 127, 127, 127, 127, 126,
                126, 127, 127, 1, 127, 0x60, 1, 127, 1, 127,
            ],
        );
        let mut entries = vec![u8::try_from(imports.len()).unwrap()];
        for &(namespace, name, kind, ty) in imports {
            blob(&mut entries, namespace.as_bytes());
            blob(&mut entries, name.as_bytes());
            entries.extend([kind, ty]);
        }
        section(&mut m, 2, &entries);
        section(&mut m, 3, &[2, 2, 3]);
        section(&mut m, 4, &[1, 0x70, 0, 1]);
        section(&mut m, 7, &[1, 1, b'f', 0, export]);
        if start {
            section(&mut m, 8, &[export]);
        }
        section(&mut m, 9, &[1, 0, 0x41, 0, 0x0b, 1, element]);
        section(&mut m, 10, &[2, 2, 0, 0x0b, 2, 0, 0x0b]);
        m
    }
    fn check(m: &[u8], allowed: &[&'static str]) -> Result<()> {
        verify_with_imports(
            m,
            &Exports::from([("f".into(), (vec![], vec![]))]),
            &allowed.iter().copied().collect(),
        )
    }
    #[test]
    fn stream_imports() {
        for (name, index) in [
            ("fd_read", 4),
            ("fd_write", 4),
            ("path_open", 5),
            ("fd_close", 6),
        ] {
            let entry = (MODULE, name, 0, index);
            let mut good = module(&[entry], 1, 2, false);
            check(&good, &[name]).unwrap();
            assert!(check(&good, &[]).is_err());
            good.pop();
            assert!(check(&good, &[name]).is_err());
            for bad in [
                module(&[(MODULE, name, 0, 1)], 1, 2, false),
                module(&[(MODULE, name, 0, 7)], 1, 2, false),
                module(&[(MODULE, name, 2, 4)], 1, 2, false),
                module(&[entry, entry], 2, 3, false),
                module(&[entry], 1, 2, true),
                module(&[entry], 0, 2, false),
            ] {
                assert!(check(&bad, &[name]).is_err());
            }
        }
    }
    const OPEN: &str = r#"export "C" fn a(let fs:cap Fs[ReadOnly,Root("/")],let b:Slice[u8])->u32{
 let r=wasi_path_open_ro(fs,3u32,b);
 match sink r {Ok(fd)=>match wasi_fd_close(fs,sink fd){Ok(_)=>0u32,Err(e)=>e},Err(e)=>e}
 }"#;

    fn open_program(source: &str, grants: &str) -> (silex_typeck::TypedProgram, IrProgram) {
        use silex_diag::{DiagBag, FileId};
        use silex_typeck::BuildPolicy;
        let mut d = DiagBag::new();
        let module =
            silex_parser::parse_module(FileId(0), &format!("module m {source}"), &mut d).unwrap();
        let policy = BuildPolicy::parse(
            &format!("[policy]\ncapabilities=[{grants}]"),
            FileId(1),
            &mut d,
        )
        .unwrap();
        let layout = silex_ast::TargetLayout::from_triple(Some("wasm32-wasip1")).unwrap();
        let p = silex_typeck::check_package_for_target(
            &[("m.sx".into(), module)],
            policy,
            false,
            layout,
            &mut d,
        )
        .unwrap()
        .pop()
        .unwrap();
        let ir = silex_ir::lower_program(&p, &mut d).unwrap();
        (p, ir)
    }

    #[test]
    fn open_roots_are_local_to_each_function() {
        let second = OPEN.replace("fn a(", "fn b(").replace('/', "/sandbox");
        let (p, mut ir) = open_program(
            &format!("{OPEN}\n{second}"),
            r#""Fs[ReadOnly, Root(\"/\")]","Fs[ReadOnly, Root(\"/sandbox\")]""#,
        );
        let mut d = silex_diag::DiagBag::new();
        assert!(crate::checked_wasm_imports(&p, &ir, &mut d).is_some());
        let mut swapped = 0;
        for inst in ir
            .functions
            .iter_mut()
            .flat_map(|f| &mut f.blocks)
            .flat_map(|b| &mut b.insts)
        {
            if let silex_ir::IrInst::WasiPathOpenRo(.., root) = &mut inst.kind {
                *root = if root == "/" { "/sandbox" } else { "/" }.into();
                swapped += 1;
            }
        }
        assert_eq!(swapped, 2);
        assert!(crate::checked_wasm_imports(&p, &ir, &mut d).is_none());
    }
    #[test]
    fn read_only_open_cannot_authorize_create() {
        let (p, mut ir) = open_program(OPEN, r#""Fs[ReadOnly, Root(\"/\")]""#);
        let mut d = silex_diag::DiagBag::new();
        assert_eq!(
            allowed_imports(&p, &ir),
            Imports::from(["path_open", "fd_close"])
        );
        silex_ir::verify_ir(&ir).unwrap();
        let mut forged = ir.clone();
        for inst in forged
            .functions
            .iter_mut()
            .flat_map(|f| &mut f.blocks)
            .flat_map(|b| &mut b.insts)
        {
            if let silex_ir::IrInst::WasiPathOpenRo(.., root) = &mut inst.kind {
                *root = "/sandbox".into();
            }
        }
        assert!(authorized_imports(&p, &forged).is_none());
        for bad in ["", "/a/..", &format!("/{}", "a".repeat(256))] {
            for inst in forged
                .functions
                .iter_mut()
                .flat_map(|f| &mut f.blocks)
                .flat_map(|b| &mut b.insts)
            {
                if let silex_ir::IrInst::WasiPathOpenRo(.., root) = &mut inst.kind {
                    *root = bad.into();
                }
            }
            assert!(silex_ir::verify_ir(&forged).is_err());
        }
        for make_wrong in [
            |inst: &mut silex_ir::IrInst| match inst {
                silex_ir::IrInst::WasiFdClose(_, root) => {
                    *root = "/sandbox".into();
                    true
                }
                _ => false,
            },
            |inst: &mut silex_ir::IrInst| match inst {
                silex_ir::IrInst::WasiFdReadHandle(.., root) => {
                    *root = "/sandbox".into();
                    true
                }
                _ => false,
            },
            |inst: &mut silex_ir::IrInst| match inst {
                silex_ir::IrInst::WasiFdWriteHandle(.., root) => {
                    *root = "/sandbox".into();
                    true
                }
                _ => false,
            },
        ] {
            let mut wrong_handle = ir.clone();
            let mut mutated = false;
            for i in wrong_handle
                .functions
                .iter_mut()
                .flat_map(|f| &mut f.blocks)
                .flat_map(|b| &mut b.insts)
            {
                if make_wrong(&mut i.kind) {
                    mutated = true;
                }
            }
            if mutated {
                silex_ir::verify_ir(&wrong_handle).unwrap();
                assert!(authorized_imports(&p, &wrong_handle).is_none());
            }
        }
        for name in [
            "fd_read",
            "fd_write",
            "fd_prestat_get",
            "fd_prestat_dir_name",
        ] {
            let bytes = self::module(&[(MODULE, name, 0, 1)], 1, 2, false);
            assert_eq!(check(&bytes, &[]), Err("WASM imports are forbidden"));
            assert_eq!(
                check(&bytes, &["path_open", "fd_close"]),
                Err("unauthorized WASM import")
            );
        }
        for i in ir
            .functions
            .iter_mut()
            .flat_map(|f| &mut f.blocks)
            .flat_map(|b| &mut b.insts)
        {
            if let silex_ir::IrInst::WasiPathOpenRo(a, b, c, d, ref root) = i.kind {
                i.kind = silex_ir::IrInst::WasiPathOpenCreate(a, b, c, d, root.clone());
            }
        }
        assert_eq!(
            lowered_imports(&ir),
            Imports::from(["path_open", "fd_close"])
        );
        assert!(allowed_imports(&p, &ir).is_empty());
        assert!(crate::checked_wasm_imports(&p, &ir, &mut d).is_none());
    }
    #[test]
    fn read_only_token_under_write_grant() {
        use silex_diag::{DiagBag, FileId};
        use silex_typeck::{BuildPolicy, PackageId};
        let mut d = DiagBag::new();
        let source = r#"module m export "C" fn read(let fs:cap Fs[ReadOnly,Root("/")],inout b:MutSlice[u8])->usize{
 match wasi_fd_read(fs,0u32,inout b){Ok(n)=>n,Err(e)=>0usize}
 }"#;
        let module = silex_parser::parse_module(FileId(0), source, &mut d).unwrap();
        let policy = BuildPolicy::parse(
            r#"[policy]
capabilities=["Fs[ReadWrite, Root(\"/\")]"]"#,
            FileId(1),
            &mut d,
        )
        .unwrap();
        let layout = silex_ast::TargetLayout::from_triple(Some("wasm32-wasip1")).unwrap();
        let mut p = silex_typeck::check_package_for_target(
            &[("m.sx".into(), module)],
            policy,
            false,
            layout,
            &mut d,
        )
        .unwrap()
        .pop()
        .unwrap();
        let mut ir = silex_ir::lower_program(&p, &mut d).unwrap();
        assert_eq!(
            imports(admitted_ops(&p, &ir).into_iter().flatten().collect()),
            Imports::from(["fd_read"])
        );
        assert_eq!(allowed_imports(&p, &ir), Imports::from(["fd_read"]));
        for i in ir
            .functions
            .iter_mut()
            .flat_map(|f| &mut f.blocks)
            .flat_map(|b| &mut b.insts)
        {
            if let silex_ir::IrInst::WasiFdRead(a, b, c, d) = i.kind {
                i.kind = silex_ir::IrInst::WasiFdWrite(a, b, c, d);
            }
        }
        assert!(allowed_imports(&p, &ir).is_empty());
        // An unauthorized call in the same unit must deny the import even if another call is valid.
        let mut unauthorized = p.mono_fns[0].clone();
        unauthorized.defining_package = PackageId::Dep {
            key: "untrusted".into(),
            lock_digest: "00".into(),
        };
        p.mono_fns.push(unauthorized);
        assert!(imports(admitted_ops(&p, &ir).into_iter().flatten().collect()).is_empty());
        p.mono_fns.pop();
        p.package_policies
            .get_mut(&PackageId::Root)
            .unwrap()
            .capabilities
            .clear();
        assert!(imports(admitted_ops(&p, &ir).into_iter().flatten().collect()).is_empty());
    }
    #[test]
    fn imports_are_a_subset() {
        let none = module(&[], 0, 1, false);
        let clock = module(&[(MODULE, CLOCK, 0, 0)], 1, 2, false);
        let both = module(
            &[(MODULE, CLOCK, 0, 0), (MODULE, RANDOM, 0, 1)],
            2,
            3,
            false,
        );
        check(&none, &[]).unwrap();
        check(&clock, &[CLOCK]).unwrap();
        for m in [&none, &clock, &both] {
            check(m, &[CLOCK, RANDOM]).unwrap();
        }
        assert!(check(&clock, &[]).is_err());
        assert!(check(&both, &[CLOCK]).is_err());
    }
    #[test]
    fn reject_invalid_imports() {
        let clock = (MODULE, CLOCK, 0, 0);
        let allowed = &[CLOCK, RANDOM];
        assert_eq!(
            check(&module(&[clock, clock], 2, 3, false), allowed),
            Err("duplicate WASM import")
        );
        for (entry, error) in [
            (("env", CLOCK, 0, 0), "unauthorized WASM import"),
            ((MODULE, "fd_write", 0, 0), "unauthorized WASM import"),
            ((MODULE, CLOCK, 2, 0), "non-function WASM import"),
            ((MODULE, CLOCK, 0, 1), "invalid WASI signature"),
            ((MODULE, RANDOM, 0, 0), "invalid WASI signature"),
            ((MODULE, RANDOM, 0, 7), "invalid import type index"),
        ] {
            assert_eq!(check(&module(&[entry], 1, 2, false), allowed), Err(error));
        }
    }
    #[test]
    fn unified_indices_and_start() {
        let run = |export, element, start| {
            check(
                &module(&[(MODULE, CLOCK, 0, 0)], export, element, start),
                &[CLOCK],
            )
        };
        run(1, 2, false).unwrap();
        assert_eq!(run(1, 3, false), Err("invalid element function"));
        assert_eq!(run(0, 2, false), Err("re-exported import"));
        assert_eq!(
            run(2, 2, false),
            Err("unexpected export or signature mismatch")
        );
        assert_eq!(run(1, 2, true), Err("WASM start section forbidden"));
        let mut m = module(&[(MODULE, CLOCK, 0, 0)], 1, 2, false);
        m.truncate(m.len() - 9);
        section(&mut m, 10, &[1, 2, 0, 0x0b]);
        assert_eq!(check(&m, &[CLOCK]), Err("inconsistent code or data count"));
    }
}
