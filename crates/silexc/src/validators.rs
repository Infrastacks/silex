use super::{Command, DiagBag, Diagnostic, ErrorCode, ReleaseArtifacts, Span, TempDirGuard, fs};

pub(super) fn validate(a: &ReleaseArtifacts, emit: &str, strict: bool, d: &mut DiagBag) -> bool {
    for kind in emit.split(',') {
        let (data, tools): (&str, &[&str]) = match kind {
            "mlir" => (&a.mlir_text, &["mlir-opt"]),
            "ptx" => (&a.ptx, &["ptxas"]),
            "spv" => (&a.spv, &["spirv-val", "mlir-translate"]),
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
            let run = |tool: &str, args: &[&str]| {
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
            };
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
