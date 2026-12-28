use super::{Command, DiagBag, Diagnostic, ErrorCode, ReleaseArtifacts, Span, TempDirGuard, fs};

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

pub(super) fn serialize_spirv(mlir: &str) -> Result<Vec<u8>, String> {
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
    run_tool(
        dir,
        "spirv-val",
        &["--target-env", "vulkan1.2", "binary.spv"],
    )?;
    let bytes = fs::read(dir.join("binary.spv")).map_err(|e| e.to_string())?;
    if bytes.len() < 20
        || !bytes.len().is_multiple_of(4)
        || bytes[..4] != 0x0723_0203_u32.to_le_bytes()
        || bytes[4..8] != 0x0001_0500_u32.to_le_bytes()
    {
        return Err("invalid SPIR-V 1.5 binary header or word count".into());
    }
    Ok(bytes)
}
