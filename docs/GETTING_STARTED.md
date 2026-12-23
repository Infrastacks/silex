# Getting Started with Silex

This guide walks through building `silexc` from source, selecting targets, compiling your first native and WebAssembly programs, and using the core developer workflow.

## Prerequisites

- **Rust toolchain:** MSRV **1.96** (edition 2024). The repository pins `1.96.1` with `clippy` and `rustfmt` in `rust-toolchain.toml`.
- **Native linker / C toolchain:** Clang (macOS Apple Clang or Linux Clang/LLD) for `--release` native object generation and `silexc test` runner linking.
- **WebAssembly (optional):** Clang with WebAssembly backend plus `wasm-ld` (`--require-wasm-tools`) to link `wasm32-unknown-unknown` and `wasm32-wasip1` modules.
- **GPU validation (optional):** `mlir-opt`, `ptxas`, `mlir-translate`, and `spirv-val` for `--require-gpu-tools`.

## Building `silexc` from Source

```sh
git clone https://github.com/Infrastacks/silex.git
cd silex
cargo build --release --locked -p silexc
./target/release/silexc --version
```

For this release, the command prints `silexc 1.0.0`. See [release verification](../SECURITY.md).

All 44 external crates in `Cargo.lock` are pinned. For offline builds once the Cargo cache is populated, add `--offline`.

To run the compiler test suite:

```sh
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
```

## Platform Support Matrix

| Tier | Host / Target Triple | Support Scope | Notes |
|---|---|---|---|
| **Tier 1 (Native Host)** | `aarch64-apple-darwin` (macOS ARM64) | Full Cranelift dev + LLVM/MLIR release, `test`, `inspect`, `fmt` | Primary development and release verification host |
| **Tier 1 (Native Host)** | `x86_64-unknown-linux-gnu` (Linux `x86_64`) | Full Cranelift dev + LLVM/MLIR release, `test`, `inspect`, `fmt` | Hosted CI native build, C ABI linkage & execution |
| **Cross-Compile** | `aarch64-unknown-linux-gnu` | Cranelift dev + LLVM/MLIR release object/archive emission | Default host triple on Linux ARM64 |
| **Bare-Metal (64-bit)** | `x86_64-unknown-none-elf`, `aarch64-unknown-none-elf` | `--release --freestanding`; default 16,384-byte static stack budget | `noredzone` on x86-64; MMU/Normal memory required on AArch64; no board execution |
| **Bare-Metal (32-bit)** | `riscv32imac-unknown-none-elf`, `thumbv7em-none-eabihf` | `--release --freestanding`; default 4,096-byte static stack budget | Compile-and-layout verified; object output requires a target-capable Clang; no board execution |
| **WebAssembly** | `wasm32-unknown-unknown` | `--release --emit=wasm`; zero imports enforced; 4,096-byte default stack budget | Requires Clang + `wasm-ld` |
| **WebAssembly (WASI)** | `wasm32-wasip1` | `--release --emit=wasm`; only authorized `Clock`, `Rng`, `Fs` imports | Requires Clang + `wasm-ld`; launcher enforces preopen isolation |
| **GPU (IR / Kernel)** | PTX (NVPTX), SPIR-V (MLIR) | `--emit=mlir,ptx,spv` with optional `--require-gpu-tools` | Sequential CPU simulation via `silexc test --gpu=sim` (no race detection) |

## Your First Native Program

Save the following as `hello.sx`:

```sx
module hello

export "C" fn add_checked(let a: u32, let b: u32) -> u32 {
    a + b
}

test "add_checked" {
    if add_checked(19u32, 23u32) != 42u32 {
        trap();
    }
}
```

Check, test, format-check, inspect, and build:

```sh
# Fast verification (Cranelift / type / MVS / linear / space / capability / refinement)
silexc check --no-cache hello.sx

# Execute embedded `test` blocks via Cranelift
silexc test hello.sx

# Verify canonical formatting
silexc fmt --check hello.sx

# Inspect target layout, types, traits, functions, and stack estimates as JSON
silexc inspect --json hello.sx

# Emit native release object, static archive, C header, and capability manifest
silexc build --release --no-cache --emit=obj,lib,header,caps --out out hello.sx
```

## Your First Verified Helper with Contracts

Internal helpers can declare `requires` and `ensures` predicates that the compiler proves statically. C ABI entry points (`export "C"`) validate untrusted inputs before calling them:

```sx
module bounds_demo

fn first_byte(let buf: Slice[u8]) -> u8 requires 1usize <= buf.len {
    buf[0]
}

export "C" fn read_first(let buf: Slice[u8]) -> u8 {
    if 1usize <= buf.len {
        return first_byte(buf);
    }
    0u8
}
```

## Your First WebAssembly (`wasm32-wasip1`) Module

On `wasm32-wasip1`, every host call requires an explicit capability token matching the package manifest (`silex.toml`). This snippet checks cleanly for `wasm32-wasip1`:

```sx,wasi
module wasi_hello

export "C" fn get_time(let clock: cap Clock) -> u64 {
    match wasi_clock_time_get(clock, 0u32) {
        Ok(t) => t,
        Err(_) => 0u64,
    }
}
```

Compile to a linked `.wasm` module with a matching `silex.toml` authorizing `Clock`:

```sh
silexc build --target wasm32-wasip1 --release --no-cache --require-wasm-tools --emit=wasm,header,caps --out out .
```

For a complete dual-root WASI file relay using linear `WasiFd[Root("/in")]` and `WasiFd[Root("/out")]`, see [benchmarks/wasi_fs_relay/](../benchmarks/wasi_fs_relay/).

## Daily Workflow Summary

| Command | Purpose |
|---|---|
| `silexc check` | Parse, type-check, MVS/linear/space/capability check, refinement proofs, stack check |
| `silexc build` | Emit `.o`, `lib*.a`, `.h`, `.caps.json`, `.sx.ir`, `.ll`, `.mlir`, `.ptx`, `.spv.mlir`, or `.wasm` |
| `silexc test` | Compile and run `test "..."` blocks (optionally `--release` or `--gpu=sim`) |
| `silexc fmt` | Canonical AST-preserving formatter (`--check` for CI) |
| `silexc inspect --json` | Emit schema v1 JSON summary of layouts, traits, contracts, and stack budgets |
| `silexc lock` | Generate or verify `silex.lock` for vendored package graphs |
| `silexc --explain <CODE>` | Print the explanation for any `E0xxx` diagnostic code |

> **Cache hygiene:** `silexc check` and `silexc build --release` support opt-in local caching (`--cache-dir <path>`). For CI, release, signing, and audit evidence builds, always pass `--no-cache` and set `SILEX_CACHE_DIR=""`. See [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md#cache-and-tool-hash-trust-boundary).

## Next Steps

- [LANGUAGE_GUIDE.md](LANGUAGE_GUIDE.md) — Complete tour of Silex language features and known limitations.
- [CLI_AND_DIAGNOSTICS.md](CLI_AND_DIAGNOSTICS.md) — Full CLI reference, stability policy, and every `E01xx`–`E09xx` error code.
- [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md) — Threat model, compile-time guarantees, and runtime trust boundaries.
- [SPEC.md](SPEC.md) — Detailed language specification and parity matrix.
- [BENCHMARKS.md](BENCHMARKS.md) — Measured compile times, object sizes, and workload methodology.
