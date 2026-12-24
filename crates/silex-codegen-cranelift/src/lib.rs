#![forbid(unsafe_code)]
//! Silex object, static library and C interface generation.
mod caps;
pub use caps::validate_caps_json;
mod dwarf;
mod header;
mod lower;

pub use header::{merge_caps_json, merge_headers, render as render_interface};

use ar_archive_writer::{
    ArchiveKind, DEFAULT_OBJECT_READER, NewArchiveMember, write_archive_to_stream,
};
use cranelift_codegen::{
    isa,
    settings::{self, Configurable},
};
use cranelift_module::default_libcall_names;
use cranelift_object::{
    ObjectBuilder, ObjectModule,
    object::{macho::PLATFORM_MACOS, write::MachOBuildVersion},
};
use silex_diag::{DiagBag, Diagnostic, ErrorCode, Span};
use silex_typeck::TypedProgram;
use std::io::Cursor;
use target_lexicon::{BinaryFormat, Triple};

/// macOS 13.0 encoded as `xxxx.yy.zz` nibbles for `LC_BUILD_VERSION`.
const MACOS_MIN_VERSION: u32 = 0x000d_0000;

type Res<T> = Result<T, Box<dyn std::error::Error>>;

/// Target and archive member name. A missing triple selects the build host.
#[derive(Debug, Clone)]
pub struct CodegenOptions<'a> {
    pub debug_info: bool,
    pub sources: Option<&'a silex_diag::SourceMap>,
    pub target_triple: Option<String>,
    pub module_name: String,
}
impl Default for CodegenOptions<'_> {
    fn default() -> Self {
        Self {
            target_triple: None,
            debug_info: false,
            sources: None,
            module_name: "silex".into(),
        }
    }
}

/// A relocatable object, its indexed static library, and the C interface files.
#[derive(Debug)]
pub struct EmittedArtifacts {
    pub object: Vec<u8>,
    pub archive: Vec<u8>,
    pub header: String,
    pub caps_json: String,
}

/// Emit only the host object using the default module name.
pub fn emit_object(program: &TypedProgram, diags: &mut DiagBag) -> Option<Vec<u8>> {
    Some(emit_all(program, &CodegenOptions::default(), diags)?.object)
}

/// Lower a verified, monomorphized program. On failure, append a diagnostic
/// and return no artifacts. Existing errors prevent code generation.
pub fn emit_all(
    program: &TypedProgram,
    opts: &CodegenOptions,
    diags: &mut DiagBag,
) -> Option<EmittedArtifacts> {
    emit_all_with_proofs(program, opts, diags, None)
}
pub fn emit_all_with_proofs(
    program: &TypedProgram,
    opts: &CodegenOptions,
    diags: &mut DiagBag,
    proofs: Option<&silex_refine::RefinementProofs<'_>>,
) -> Option<EmittedArtifacts> {
    emit_with_budget(
        program,
        opts,
        diags,
        proofs,
        &mut silex_ir::DataBudget::default(),
    )
}
/// Share the read-only data limit across all objects in a test archive.
pub fn emit_with_budget(
    program: &TypedProgram,
    opts: &CodegenOptions,
    diags: &mut DiagBag,
    proofs: Option<&silex_refine::RefinementProofs<'_>>,
    budget: &mut silex_ir::DataBudget,
) -> Option<EmittedArtifacts> {
    silex_ir::check_target(program, opts.target_triple.as_deref(), true, diags)?;
    let ir = silex_ir::lower_with_budget(program, proofs, diags, budget)?;
    ir.require_cpu_dispatch(diags)?;
    generate(program, &ir, opts)
        .map_err(|err| {
            diags.push(Diagnostic::error(
                ErrorCode::E0603_CODEGEN_ERROR,
                Span::dummy(),
                err.to_string(),
            ));
        })
        .ok()
}
/// Bundle one or more relocatable object members into a single indexed static archive.
pub fn bundle_archive(
    members: &[(String, Vec<u8>)],
    target_triple: Option<&str>,
    diags: &mut DiagBag,
) -> Option<Vec<u8>> {
    silex_ir::validate_target(target_triple, diags)?;
    bundle_archive_inner(members, target_triple)
        .map_err(|err| {
            diags.push(Diagnostic::error(
                ErrorCode::E0603_CODEGEN_ERROR,
                Span::dummy(),
                err.to_string(),
            ));
        })
        .ok()
}

fn parse_target(target_triple: Option<&str>) -> Res<(Triple, ArchiveKind)> {
    let triple = match target_triple {
        None => Triple::host(),
        Some(s) => s.parse().map_err(|_| format!("invalid target {s}"))?,
    };
    let kind = match triple.binary_format {
        BinaryFormat::Macho => ArchiveKind::Darwin64,
        BinaryFormat::Elf => ArchiveKind::Gnu,
        _ => return Err("unsupported object format".into()),
    };
    Ok((triple, kind))
}

fn archive_member_name(name: &str) -> String {
    if std::path::Path::new(name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("o"))
    {
        name.to_owned()
    } else {
        format!("{name}.o")
    }
}

fn write_archive(members: &[(String, Vec<u8>)], kind: ArchiveKind) -> Res<Vec<u8>> {
    let archive_members: Vec<_> = members
        .iter()
        .map(|(name, bytes)| {
            NewArchiveMember::new(bytes, &DEFAULT_OBJECT_READER, archive_member_name(name))
        })
        .collect();
    let mut out = Cursor::new(vec![]);
    write_archive_to_stream(&mut out, &archive_members, kind, false, None)?;
    Ok(out.into_inner())
}

fn bundle_archive_inner(
    members: &[(String, Vec<u8>)],
    target_triple: Option<&str>,
) -> Res<Vec<u8>> {
    if members.is_empty() {
        return Err("cannot bundle empty archive".into());
    }
    let (_, kind) = parse_target(target_triple)?;
    write_archive(members, kind)
}

fn generate(
    p: &TypedProgram,
    ir: &silex_ir::IrProgram,
    opts: &CodegenOptions,
) -> Res<EmittedArtifacts> {
    let (triple, kind) = parse_target(opts.target_triple.as_deref())?;
    let binary_format = triple.binary_format;
    if triple
        .pointer_width()
        .map_err(|()| "unknown pointer width")?
        .bits()
        != 64
        || triple.endianness() != Ok(target_lexicon::Endianness::Little)
    {
        return Err("requires a little-endian 64-bit target".into());
    }
    let mut flags = settings::builder();
    for (key, value) in [
        ("opt_level", "speed"),
        ("is_pic", "true"),
        ("enable_probestack", "true"),
        ("probestack_strategy", "inline"),
    ] {
        flags.set(key, value)?;
    }
    if opts.debug_info {
        flags.set("preserve_frame_pointers", "true")?;
    }
    let isa = isa::lookup(triple)?.finish(settings::Flags::new(flags))?;
    let name = &opts.module_name;
    let mut module = ObjectModule::new(ObjectBuilder::new(
        isa,
        name.clone(),
        default_libcall_names(),
    )?);
    let code = lower::compile(ir, &mut module, opts.debug_info)?;
    let mut product = module.finish();
    if binary_format == BinaryFormat::Macho {
        let mut build_version = MachOBuildVersion::default();
        build_version.platform = PLATFORM_MACOS;
        build_version.minos = MACOS_MIN_VERSION;
        build_version.sdk = MACOS_MIN_VERSION;
        product.object.set_macho_build_version(build_version);
    }
    if opts.debug_info {
        dwarf::emit(
            &mut product,
            ir,
            opts.sources.ok_or("missing source map")?,
            code,
        )?;
    }
    let object = product.emit()?;
    let archive = write_archive(&[(name.clone(), object.clone())], kind)?;
    let (header, caps_json) = header::render(p, name)?;
    Ok(EmittedArtifacts {
        object,
        archive,
        header,
        caps_json,
    })
}
