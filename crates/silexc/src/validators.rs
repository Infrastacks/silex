use super::{Command, DiagBag, Diagnostic, ErrorCode, ReleaseArtifacts, Span, TempDirGuard, fs};
use silex_codegen_mlir::SpirvKernelAbiRecord;

pub(super) fn validate(a: &ReleaseArtifacts, emit: &str, strict: bool, d: &mut DiagBag) -> bool {
    for kind in emit.split(',') {
        let (data, tools): (&str, &[&str]) = match kind {
            "mlir" => (&a.mlir_text, &["mlir-opt"]),
            "ptx" => (&a.ptx, &["ptxas"]),
            "spv" => (&a.spv, &["spirv-val", "mlir-translate"]),
            "spv-bin" => {
                // Serialization and validation run together before the metadata hash is computed.
                if a.spv_binary.is_none() {
                    d.push(Diagnostic::error(
                        ErrorCode::E0605_CODEGEN_ERROR,
                        Span::dummy(),
                        "missing validated SPIR-V binary",
                    ));
                    return false;
                }
                continue;
            }
            _ => continue,
        };
        let check = || -> Result<(), String> {
            let mut missing = vec![];
            for tool in tools {
                match Command::new(tool).arg("--version").output() {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => missing.push(*tool),
                    Err(e) => return Err(format!("{tool}: {e}")),
                    Ok(o) if !o.status.success() => return Err(format!("{tool} --version failed")),
                    _ => {}
                }
            }
            if !missing.is_empty() {
                let msg = format!("missing GPU tools: {}", missing.join(", "));
                if strict {
                    return Err(msg);
                }
                eprintln!("{kind} validation skipped: {msg}");
                return Ok(());
            }
            let guard = TempDirGuard::create("sxvalidate").map_err(|e| e.to_string())?;
            let dir = &guard.0;
            fs::write(dir.join("input"), data).map_err(|e| e.to_string())?;
            let run = |tool: &str, args: &[&str]| run_tool(dir, tool, args);
            match kind {
                "mlir" => run("mlir-opt", &["input", "-o", "output"]),
                "ptx" => run("ptxas", &["-arch=sm_80", "input", "-o", "output"]),
                _ => {
                    run(
                        "mlir-translate",
                        &[
                            "--no-implicit-module",
                            "--serialize-spirv",
                            "input",
                            "-o",
                            "binary.spv",
                        ],
                    )?;
                    run("spirv-val", &["binary.spv"])
                }
            }
        };
        if let Err(e) = check() {
            d.push(Diagnostic::error(
                ErrorCode::E0605_CODEGEN_ERROR,
                Span::dummy(),
                e,
            ));
            return false;
        }
    }
    true
}

fn run_tool(dir: &std::path::Path, tool: &str, args: &[&str]) -> Result<(), String> {
    let o = Command::new(tool)
        .args(args)
        .current_dir(dir)
        .output()
        .map_err(|e| format!("{tool}: {e}"))?;
    if !o.status.success() {
        return Err(format!(
            "{tool} validation failed: {}",
            String::from_utf8_lossy(&o.stderr)
        ));
    }
    Ok(())
}

pub(super) fn serialize_spirv(
    mlir: &str,
    records: &[SpirvKernelAbiRecord],
) -> Result<Vec<u8>, String> {
    let guard = TempDirGuard::create("sxvalidate").map_err(|e| e.to_string())?;
    let dir = &guard.0;
    fs::write(dir.join("input.spv.mlir"), mlir).map_err(|e| e.to_string())?;
    run_tool(
        dir,
        "mlir-translate",
        &[
            "--no-implicit-module",
            "--serialize-spirv",
            "input.spv.mlir",
            "-o",
            "binary.spv",
        ],
    )?;
    let path = dir.join("binary.spv");
    let bytes = inject_abi(fs::read(&path).map_err(|e| e.to_string())?, records)?;
    fs::write(path, &bytes).map_err(|e| e.to_string())?;
    run_tool(
        dir,
        "spirv-val",
        &["--target-env", "vulkan1.2", "binary.spv"],
    )?;
    Ok(bytes)
}

fn inject_abi(mut bytes: Vec<u8>, records: &[SpirvKernelAbiRecord]) -> Result<Vec<u8>, String> {
    if bytes.len() < 20
        || !bytes.len().is_multiple_of(4)
        || bytes[..4] != 0x0723_0203_u32.to_le_bytes()
        || bytes[4..8] != 0x0001_0500_u32.to_le_bytes()
    {
        return Err("invalid SPIR-V 1.5 binary header or word count".into());
    }
    // SPIR-V 1.5 §2.4. Skip the module preamble and debug instructions.
    // Keep scanning after the insertion point to reject truncated instructions.
    let mut at = 20;
    let mut insert = None;
    while at < bytes.len() {
        let op = u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        let len = usize::from(u16::from_le_bytes([bytes[at + 2], bytes[at + 3]])) * 4;
        if len == 0 || len > bytes.len() - at {
            return Err("invalid SPIR-V instruction length".into());
        }
        if !matches!(op, 0 | 2..=7 | 10 | 11 | 14..=17 | 330 | 331) {
            insert.get_or_insert(at);
        }
        at += len;
    }
    let mut debug = Vec::new();
    for record in records {
        let args = if record.args.is_empty() {
            "none".into()
        } else {
            record.args.join(",")
        };
        let line = format!(
            "silex.spv.abi.v2 {} local_size_x={} shared_bytes={} args={args}",
            record.name, record.local_size_x, record.shared_bytes
        );
        let words = u16::try_from(1 + (line.len() + 1).div_ceil(4))
            .map_err(|_| "SPIR-V ABI record too long")?;
        let end = debug.len() + usize::from(words) * 4;
        debug.extend(330_u16.to_le_bytes());
        debug.extend(words.to_le_bytes());
        debug.extend(line.as_bytes());
        debug.resize(end, 0);
    }
    let pos = insert.unwrap_or(at);
    bytes.splice(pos..pos, debug);
    Ok(bytes)
}
