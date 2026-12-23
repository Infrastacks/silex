# Changelog

All notable changes to Silex (`silexc`) are documented in this file.

## [1.0.0]

### Phase 12 — General Availability (M50–M52)
- **Release governance (M52)** adds licensing and attribution, private security reporting, release verification instructions and read-only CI for fork pull requests.
- **Associated-type declaration bounds (M50):** Support single-level user-declared trait bounds on trait associated types (`trait Container { type Item: Hashable; }`), proved once per `impl` at declaration time in the trait's defining module (`E0228` on failure, `E0233` on unsupported bound forms).
- **Fail-closed object cache tool-hash fast-path (M50):** Sidecar `(path, dev, ino, size, mtime_ns, ctime_ns) -> sha256` with `fstat` re-check, 1 MiB minimum size, 2-second `ctime` age guard, and mode `0600` enforcement.
- **Hosted Linux CI & hygiene hardening (M50):** Fixed `m35` Linux disassembler discovery, removed host-home paths from contributor docs, expanded dynamic credential scanning in `m49`, and enforced `[lints] workspace = true` across all 10 member manifests.
- **Public documentation suite & packaging metadata (M51):** Added `GETTING_STARTED.md`, `LANGUAGE_GUIDE.md`, `CLI_AND_DIAGNOSTICS.md`, `SECURITY_ARCHITECTURE.md`, and `CHANGELOG.md`; refreshed `README.md`, `SPEC.md`, `BENCHMARKS.md`, and `skills/silex/SKILL.md`; populated workspace crate packaging metadata (`publish = false`, `rust-version = "1.96"`, `Apache-2.0 OR MIT`); added automated doc-code, error-code, link, and metadata verification (`crates/silexc/tests/m51.rs`).

## [0.11.0] — Phase 11 (M46–M49)
- Associated-type equality bounds `T: Trait[Item = U]` (`E0234_ASSOC_TYPE_MISMATCH`).
- Universal range contracts `(forall i in lo..hi: P)` for single `@host` views in `requires`, `ensures`, and loop invariants.
- Linear root-indexed WASI file handles `WasiFd[Root("/in")]` with exact root matching across calls (`benchmarks/wasi_fs_relay/`).
- Offline `Cargo.lock` external dependency digest check, tracked blob hygiene scan, schema version checks, and manual CI contract verification (`m49`).

## [0.10.0] — Phase 10 (M42–M45)
- Trait associated types (`type Item;`) and generic default trait methods.
- Direct recursive descent proofs with `decreases` and `recursion_descent_proven` inspection output (`E0708_UNSUPPORTED_RECURSION_DESCENT`).
- Multi-producer single-consumer 64-byte CPU ring (`core.dma_mpsc`) and exact WASI preopen name matching (`Err(76)` on mismatch).
- Opt-in native release Clang object cache (`--cache-dir`, `--stats`, bypassed under `LD_*`/`DYLD_*`, `--locked`, `--no-cache`, dev, and WASM).

## [0.9.0] — Phase 9 (M38–M41)
- Strict unsigned loop termination descent proofs (`decreases`, `E0707_DECREASES_DESCENT`).
- Coherent CPU DMA fetch-add and compare-and-swap atomics and separated 64-byte SPSC ring (`core.dma_ring`).
- Linear `WasiFd` handles with checked relative paths for `wasi_path_open_ro` / `wasi_path_open_create`.
- Generic trait declarations and native DWARF 4 line tables (`-g` / `--debug-info` under `/silex`).

## [0.8.0] — Phase 8 (M34–M37)
- Loop invariant entry (`E0705`) and preservation (`E0706`) checks for `while` and `for`.
- Volatile POD DMA transfers (`dma_read_pod` / `dma_write_pod`), device fences, and descriptor ring.
- Const-generic method specialization across `core.codec` and `core.ring` (`E0805_GENERIC_INSTANTIATION_LIMIT`).
- Opt-in local clean-pass verification cache for `silexc check` (`--cache-dir`, `--no-cache`, `--stats`).

## [0.7.0] — Phase 7 (M30–M33)
- Contracts with scalar struct fields, `old(self.field)` entry values, and early-exit proofs.
- Split host SPSC channels (`spsc_channel_new` / `spsc_split`) and volatile atomic DMA status words.
- Bounded WASI stdio reads/writes (`wasi_fd_read` / `wasi_fd_write`).
- Inherent methods with explicit `let`/`copy`/`inout`/`sink self` receivers and static dispatch.

## [0.6.0] — Phase 6 (M26–M29)
- Unconditional ELF32, ELF64, and ARM64 Mach-O verification of objects and archives before publication (`E0607_BINARY_VERIFY_FAILED`).
- Function contracts (`requires` / `ensures`) with call-site proofs, return proofs, and bounds-check elimination.
- Contracted TLV parser benchmark and WASI entropy digest workload (`wasm32-wasip1` `Clock` + `Rng`).

## [0.5.0] — Phase 5 (M22–M25)
- `@scoped` structs, typed `arena_alloc_slice`, and arena-backed `SliceVec`.
- WebAssembly release builds for `wasm32-unknown-unknown` (zero imports) and `wasm32-wasip1` with `wasm_verify`.
- `inspect --json` schema v1 and SARIF `2.1.0` diagnostics with UTF-16 columns.
- Systems benchmarks (`framed_codec`, `state_root`) and ELF32 RISC-V CI verification.

## [0.4.0] — Phase 4 (M18–M21)
- Capability-free embedded `core.*` modules (`core.bytes`, `core.collections`, `core.hash` with SHA-256).
- Offline vendored package graph, `silexc lock`, `--locked`, transitive capability checks, and standalone `silex-fmt`.
- Typed memory spaces (`@host`, `@enclave`, `@dma_shared`, `@gpu`), PTX/SPIR-V emission, and sequential CPU GPU simulation (`--gpu=sim`).
- Static traits with associated constants and default methods.

## [0.3.0] — Phase 3 (M16–M17)
- Type and `const` generics, static trait bounds, module coherence, bounded monomorphization, and parser/AST depth limits (`E0113`).
- Target-sized layouts, static stack budgets (`E0606`), and bare-metal targets (`riscv32imac-unknown-none-elf`, `thumbv7em-none-eabihf`, `x86_64-unknown-none-elf`, `aarch64-unknown-none-elf`).

## [0.1.0]–[0.2.0] — Phases 0–2
- Bootstrap `silexc` compiler in Rust with `#![forbid(unsafe_code)]`.
- Lexer, parser, AST, structured JSON diagnostics (`--diag=json` schema v1), MVS alias checker, linear type checker, memory-space non-leakage checker, capability checker, refinement verifier, Cranelift dev backend, and LLVM/MLIR release backend.
- Standalone Dynamo confidential-compute parity suite (`benchmarks/dynamo-confidential/`).
