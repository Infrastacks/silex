# Changelog

All notable changes to Silex (`silexc`) are documented in this file.

## Unreleased (2.1.0, M69–M72)

- Added `std.tls` (M72), a pure Silex TLS 1.3 client and Ed25519 server. Callers supply the transport and entropy. The module supports X25519, all three standard TLS 1.3 AEAD suites, incremental X.509 verification, short writes, independent key updates and authenticated shutdown.

- Added pure-Silex constant-time `std.crypto.*` (`hash`, `hkdf`, `aead`, `x25519`, `ed25519`, `ecdsa`, `rsa`, `x509`): streaming SHA-256/384/512, HMAC/HKDF-Expand-Label, verify-before-decrypt ChaCha20-Poly1305 & bitsliced AES-128/256-GCM with constant-time GHASH, X25519, Ed25519 sign/verify, verify-only ECDSA P-256/P-384 & RSA-PSS/PKCS#1 v1.5 (2048–4096-bit), and strict resumable X.509v3 chain verification with early trust-anchor matching.
- **Breaking change (M70):** `std.json` (`json_validate`, `json_object_get_*`, `json_validate_with_limit`) now enforces a fail-closed default cap of `256` active keys across open ancestor objects (`max_members <= 256`) and a `1,048,576`-scalar duplicate-key comparison budget (`JSON_MAX_DUP_SCAN_BYTES`) to prevent quadratic/amplification DoS while keeping `std.json` within default bare-metal and wasm32 stack budgets.
- Added unified streaming `std.http` (`http_parse_request_head`, `http_parse_response_head` rejecting `CONNECT` fail-closed, incremental `ChunkDecoder`, incremental WHATWG `SseParser`) and validated index-only `std.json` `JsonCursor` + fail-closed `JsonWriter`.
- **Breaking change (M69):** `silexc build --emit=exe --name my-app` now writes `my-app`. Update scripts that expect `my_app`. Library and C header names still use underscores. JSON and verbose output report the executable path.
- Added explicit Clock and Rng calls, enclave random fill, sandbox policy version 2 and a bounded Linux seccomp filter.
- Each flat vendor edge must now grant the capabilities its child declares. Add explicit grants on intermediate edges. Root settings, forwarded aliases, multiline arrays and opt-in hosted test capabilities are available.

## [2.0.0]

### Phases 14–16 — Standalone Agent-Authored Systems Runtime (M60–M67)
- **Native host I/O & capability-confined runtime (M60–M61):** Added standalone `--emit=exe` native executables with kernel-enforced `cap Fs[Mode, Root]` (`openat2` `RESOLVE_BENEATH`/`O_NOFOLLOW` on Linux; `O_NOFOLLOW` + per-component `fstat` confinement on macOS) and linear `FileHandle`, plus `cap Net[AllowHost / Listen]` with native POSIX sockets, loopback/IPv4/IPv6 allowlists, and `epoll`/`kqueue` event loops.
- **Process isolation & kernel-enforced startup confinement (M62):** Added pinned `cap Proc[Exec("<abs-path>")]`, linear `ProcHandle` / `PipeRead` / `PipeWrite` handles, and root-only `cap Sandbox` startup confinement via Landlock + seccomp-bpf on Linux (`x86_64`, kernel ≥ 6.2) and Seatbelt on macOS (`aarch64`). Enforces compile-time mutual exclusion preventing sandboxed executables from holding `Proc` or `Net` or combining `Proc` with `Fs[ReadWrite]`.
- **Structured concurrency & enclave atomics (M63):** Added `cap Thread` with scoped `thread_spawn`/`thread_join` (`ThreadHandle[R]`), cross-thread `SpscChannel` endpoint transfer, and `@enclave` `AtomicU32`/`AtomicU64` (`new`/`load`/`store`/`fetch_add`).
- **Embedded zero-ambient-authority standard library (M64):** Shipped five caller-storage `std.*` modules (`std.collections`, `std.io`, `std.json`, `std.cbor`, `std.http`) with zero hidden heap allocation and zero ambient authority.
- **Offline executable verification & runtime hardening (M65):** Added `silexc verify <exe> --manifest <silex.toml> [--expected-sha256 <hex>] [--json]` verifying immutable embedded `silex_policy` descriptors against manifest grants, `cap Stdio` (`stdio_take`), timed pipe reads and process waits (`pipe_read_timeout`, `proc_wait_timeout` returning `ProcExit`), `wrapping_mul_u64`, and compile-time thread transfer limits.
- **Flagship standalone proof (`examples/silex-shell/`, M66):** Added a complete multi-process standalone Silex application: a loopback HTTP proxy (`Net` + `Thread` only) delegating worker execution to a locked `approval` service (`Proc[Exec]`), delegating secret auth & RFC 8032 Ed25519 deterministic CBOR receipt signing to a locked `signer` service (`Fs[ReadOnly]` + `Declassify` + pure-Silex constant-time `ed25519`), and executing a kernel-confined `silex-shell-worker` (`Sandbox` + `Stdio` + `Fs[ReadOnly]` + `Thread`). Also added locked service grants (`pub fn(let root: RootCap, ...)`) with strict authority and `@enclave` non-interference isolation.
- **Tier 1 native targets & release gates (M67):** Targets Linux `x86_64` (kernel ≥ 6.2) and macOS `aarch64` across both `Cranelift` (dev) and `LLVM/MLIR` (release) backends, gates signed release archives on both Linux and macOS test suites (`needs: [test, build]`) plus exact binary `--version` matching, and preserves `#![forbid(unsafe_code)]` across all 10 compiler crates with zero external dependency drift (`44` external crates). Full RFC 8446 TLS 1.3 (`std.tls`) is planned for `v2.1.0`.

## [1.1.0]

### Phase 13 — Embedded Scale, Ergonomics & Tooling (M56–M59)
- **Package-name artifact emission & fail-closed manifest validation (M56, M58):** Package builds now derive emitted `.a`, `.h`, `.wasm`, and `.caps.json` basenames from `[package] name` in `silex.toml` (falling back to the directory name when absent, with `--pkg-name` / `--name` taking priority). **Note for existing package builds:** host link scripts (e.g. `build.rs`) that previously linked the directory basename should link the sanitized `[package] name` instead. Invalid or empty `[package] name` values now fail closed with `E0509_INVALID_CAP_POLICY`.
- **Liveness-aware stack coalescing & bare-metal `.stack_sizes` verification (M56, M58):** Coalesces non-overlapping local/temporary stack slots in the static stack budget estimator so multi-stage parsers fit inside the default `4,096 B` 32-bit budget, and adds post-codegen `.stack_sizes` call-graph + alignment-padding verification on bare-metal release builds (`E0606_STACK_BUDGET_EXCEEDED`).
- **MVS & C ABI ergonomics and diagnostic fix-its (M56):** Added scoped inline mutable slice views (`inout arr[..]`), two-phase scalar `copy` evaluation alongside `inout` borrows, `copy` mode on scalar `export "C"` parameters, and actionable `--diag=json` / `help:` fix-it hints for `E0201`, `E0301`, and `E0112`.
- **Large-codebase type-system ergonomics (M57):** Added chained associated-type projections (`T::A::B`, depth cap `16` via `E0113`) and direct method calls on `T::X`, built-in compiler-enforced structural `Copy` trait bound (`E0235_BUILTIN_TRAIT_FORBIDDEN` anti-forgery), and bounded zero-heap `dyn Trait[T1, T2, ...]` (`1..=64` concrete members, `E0236_INVALID_DYN_TRAIT`) lowered to inline stack tagged unions and exhaustive static `match` dispatch while preserving linearity, `@enclave` memory-space joins, capability unions, contracts, and stack budgets.
- **Full DWARF 4 debugging on both backends (M58):** Emits full DWARF 4 local variable and type metadata (`!DIBasicType`, `!DICompositeType`, `!DIDerivedType`, `!DILocalVariable`, `llvm.dbg.declare`/`llvm.dbg.value`) on LLVM/MLIR (`--release -g`) and pure safe-Rust ELF/Mach-O DWARF 4 sections on Cranelift (`-g`), normalized under `/silex` with zero new `Cargo.lock` dependencies.
- **Reproducible signed release packaging (M58, M59):** Added deterministic `scripts/package-release.sh` (with `--remap-path-prefix`, SHA-256 checksums, and OpenSSH Ed25519 `ssh-keygen -Y sign`/`verify`) and a tag-gated `.github/workflows/release.yml` separating zero-secret builds from `environment: release` signing.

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
