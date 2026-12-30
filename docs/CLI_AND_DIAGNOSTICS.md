# CLI Reference & Diagnostics

Complete reference for `silexc` subcommands, flags, exit codes, package manifests, stability guarantees, and all compiler error codes (`E01xx`–`E09xx`).

## Subcommands & Flags

```text
silexc --version [--no-cache]
silexc --explain <CODE>
silexc verify <executable> --manifest <silex.toml> [-p <name>|--package <name>] [--target <triple>] [--expected-sha256 <hex>] [--json] [--diag=json]
silexc inspect --json [-p <name>|--package <name>] <file.sx|dir|silex.toml> [--locked] [--target <triple>] [--freestanding] [--max-stack-bytes <N>] [--diag=human|json|sarif]
silexc lock [-p <name>|--package <name>] <dir|silex.toml> [--locked] [--diag=human|json|sarif]
silexc fmt [-p <name>|--package <name>] [--check] [--diag=human|json] <path...>
silexc parse <file.sx> [--ast=json|--emit=ast-json] [--diag=human|json]
silexc check [-p <name>|--package <name>] <file.sx|dir|silex.toml> [--cache-dir <path>] [--no-cache] [--stats] [--locked] [--target <triple>] [--freestanding] [--max-stack-bytes <N>] [--diag=human|json|sarif]
silexc build [-p <name>|--package <name>] <file.sx|dir|silex.toml> [--cache-dir <path>] [--no-cache] [--stats] [--locked] [--out <dir>] [--name <pkg>|--pkg-name <pkg>] [--target <triple>] [--cpu-profile=<name>] [--freestanding] [--boot-format=pvh|multiboot2|igvm] [--boot-tee=sev-snp|tdx] [--boot-vcpus=<1..64>] [--boot-mmio <hex_base>:<size>]... [--boot-dma-shared=<size>] [--max-stack-bytes <N>] [--dev|--release] [-g|--debug-info] [--emit=exe,obj,lib,header,caps,ir,llvm-ir,mlir,ptx,spv,spv-bin,wasm] [--require-wasm-tools] [--require-gpu-tools] [--diag=human|json|sarif]
silexc test [-p <name>|--package <name>] <file.sx|dir|silex.toml> [--no-cache] [--locked] [--dev|--release] [--allow-caps=Thread,Clock,Rng] [--gpu=sim] [--emit=mlir,ptx,spv,spv-bin] [--require-gpu-tools] [--diag=human|json]
```

### Flag Summary

| Flag | Commands | Description |
|---|---|---|
| `--version` | top-level | Print `silexc <version>` and exit `0` (accepts optional single `--no-cache` in either order; other flags exit `2`) |
| `--explain <CODE>` | top-level | Print explanation for a short (`E0412`) or full (`E0412_SPACE_LEAK`) error code |
| `--cache-dir <path>` | `check`, `build` | Enable opt-in local verification or Clang object cache (`build --release` only) |
| `-p <name>` / `--package <name>` | `check`, `build`, `test`, `fmt`, `lock`, `inspect`, `verify` | Select one workspace member by package name. Required for workspace builds, `inspect`, `verify`, and workspace SARIF output. |
| `--no-cache` | `check`, `build`, `test`, `fmt`, `lock`, `verify` | Disable cache reads and writes (required for CI, release, signing, and audit runs) |
| `--stats` | `check`, `build` | Print `cache: hit\|miss\|disabled\|bypassed` to stderr |
| `--locked` | `check`, `build`, `test`, `inspect`, `lock` | Require up-to-date `silex.lock`; disables `SILEX_CACHE_DIR` and object cache |
| `--target <triple>` | `check`, `build`, `inspect`, `verify` | Target triple (default: host) |
| `--cpu-profile=<name>` | `check`, `build`, `inspect`, `test`, `verify` | Select target ISA profile (`baseline`, `x86-64-v3`, `x86-64-vnni-int8`, `x86-64-avx512-vnni`, `armv8-dotprod`; default `baseline` or `[build] cpu_profile` in `silex.toml`). Non-baseline profiles require hosted `--release` output on a matching architecture (else `E0604`). `x86-64-vnni-int8` supports only `x86_64-unknown-linux-gnu`, requires Clang 16 or later (else `E0603`), and requires a CPU with the x86-64-v3 features and AVX-VNNI-INT8. `x86-64-avx512-vnni` supports only the same target, requires Clang 18 or later (else `E0603`), and requires the x86-64-v3 features, AVX512F/DQ/BW/VL, AVX512_VNNI and operating system support for the ZMM state (XCR0 mask `0xE6`). Hosted executables embed a baseline startup CPU guard; `--emit=obj` and `--emit=lib` carry no guard and require a compatible host CPU at link/runtime. |
| `--freestanding` | `check`, `build`, `inspect` | Freestanding mode (required for bare-metal; requires `--release` for `build`) |
| `--boot-format=pvh\|multiboot2\|igvm` | `build` | Emit a bootable 64-bit `x86_64-unknown-none-elf` PVH/Multiboot2 ELF image or IGVM v1 SEV-SNP / Intel TDX guest image (`--boot-format=igvm` requires `--boot-tee=sev-snp\|tdx`, accepts shared MMIO/DMA windows and rejects `pio_*` with `E0604`) |
| `--boot-tee=sev-snp\|tdx` | `build` | Select confidential TEE guest boot profile for `--boot-format=igvm` (required iff `--boot-format=igvm`; forbidden with `pvh`/`multiboot2`/omitted with `E0604`) |
| `--boot-vcpus=<1..64>` | `build` | Set the vCPU count of an IGVM image (default `1`). The `=` is required. Only the BSP runs `silex_main`. With 2 to 64 vCPUs, `tee_smp_run` runs a worker on every vCPU. The APs wait between dispatches, and park if the program does not use it. A missing, repeated, non-decimal or out-of-range value, or use without `--boot-format=igvm`, gives `E0604`. A layout that does not fit gives `E0609` and no image |
| `--boot-mmio <hex_base>:<size>` | `build` | Repeatable (up to 8 disjoint 4 KiB-aligned windows, `<= 512` pages total, no 2 MiB straddle) mapping uncached `PCD\|PWT\|NX` MMIO pages. PVH/Multiboot2 windows must lie in `[0x0100_0000, 0xFFFF_F000)`. IGVM windows must lie in `[0x0100_0000, 1 << 47)`, and are mapped as shared. An ordinary `mmio_*` access must not trap, because the `#VC` (vector 29) and `#VE` (vector 20) handlers end the guest. For MMIO that traps, TDX guests can use `tee_tdx_mmio_*` and SEV-SNP guests can use `tee_snp_mmio_*`. Builds without a boot format give `E0604`, and invalid windows give `E0609` |
| `--boot-dma-shared=<size>` | `build` | Reserve a 4 KiB-aligned (`4096..=2_097_152`), guard-paged `RW\|NX` DMA window. PVH/Multiboot2 zero it. For IGVM, the host controls the initial contents, so treat them as untrusted. The host must back the range. The guest converts it to shared memory before `silex_main` with SEV-SNP GHCB MSR `PSC` (`0x014`/`0x015`) or Intel TDX `MapGPA` (`0x10001`), and terminates if the conversion fails. Requires exact non-refined `fn main(sink root: RootCap, inout dma: MutSlice[u8]@dma_shared, copy dma_phys: u64)` |
| `--max-stack-bytes <N>` | `check`, `build`, `inspect` | Positive static stack limit (default: 4096 on 32-bit, 16384 on 64-bit bare metal) |
| `--dev` / `--release` | `build`, `test` | Select Cranelift dev or LLVM/MLIR release backend (mutually exclusive) |
| `-g` / `--debug-info` | `build` | Emit DWARF 4 lines, types, parameters and locals under `/silex` for native `obj,lib` builds. Add `--release` for `llvm-ir`. |
| `--out <dir>` | `build` | Output directory for generated artifacts |
| `--name <pkg>` / `--pkg-name <pkg>` | `build` | Override package artifact stem |
| `--emit=<list>` | `build`, `test` | Comma-separated outputs (`exe,obj,lib,header,caps,ir,llvm-ir,mlir,ptx,spv,spv-bin,wasm`; `h` aliases `header`; `spv-bin` always requires `mlir-translate` and `spirv-val --target-env vulkan1.2`, verifies SPIR-V 1.5 binary headers, and emits `<stem>.spv` + `<stem>.spv.bin.gpu.json` or fails closed with `E0605` publishing zero new files) |
| `--allow-caps=Thread,Clock,Rng` | `test` | Enable only listed manifest grants. The default grant is empty. A test can take one `let root: RootCap` parameter with this option. |
| `--gpu=sim` | `test` | Simulate workgroup phases on the CPU. Detect divergent barriers and conflicting byte accesses. |
| `--require-wasm-tools` | `build` | Fail if `clang` or `wasm-ld` is missing |
| `--require-gpu-tools` | `build`, `test` | Fail if required GPU validators (`mlir-opt`, `ptxas`, `mlir-translate`, `spirv-val`) are missing |
| `--json` | `inspect`, `verify` | Print the inspection or verification report |
| `--manifest <silex.toml>` | `verify` | Supply the root manifest explicitly |
| `--expected-sha256 <hex>` | `verify` | Require the full executable digest to match 64 hexadecimal digits |
| `--ast=json` / `--emit=ast-json` | `parse` | Print parsed AST as JSON |
| `--check` | `fmt` | Check formatting without modifying files (exits `1` if changes are needed) |
| `--diag=human\|json\|sarif` | most commands | Diagnostic format (`sarif` supported on `check`, `build`, `lock`, `inspect`) |

Objects and archives from `--emit=obj` and `--emit=lib` that contain a `tee_snp_mmio_*` call leave the symbol `__silex_snp_ghcb` undefined. Only the Silex IGVM linker supports this symbol. It defines the page for `--boot-format=igvm --boot-tee=sev-snp` with at least one `--boot-mmio` window. Any other image gives `E0609` with `undefined external symbol`. Do not define the symbol yourself: the page must also be converted, registered and mapped as shared.

Five other calls also leave a reserved symbol undefined. An image that does not meet the condition gives `E0609` with `undefined external symbol`:

| Call | Symbol | Image that provides it |
|---|---|---|
| `tee_snp_guest_request`, `tee_snp_extended_guest_request` | `__silex_snp_guest_req` | `--boot-format=igvm --boot-tee=sev-snp` with `--boot-dma-shared`. A `--boot-mmio` window is not needed. |
| `tee_snp_take_vmpck` | `__silex_snp_secrets` | `--boot-format=igvm --boot-tee=sev-snp`. The image then maps the secrets page as writable. |
| `tee_tdx_get_report` | `__silex_tdx_report` | `--boot-format=igvm --boot-tee=tdx` |
| `tee_tdx_get_quote` | `__silex_tdx_get_quote` | `--boot-format=igvm --boot-tee=tdx` with `--boot-dma-shared` |

The requirement applies even if the length check of a call always fails.

## Virtual workspaces

Use a directory or its `silex.toml` as the input. A virtual manifest contains only this table and key.

```toml
[workspace]
members = ["tools/reader", "tools/writer"]
```

List 1 to 64 clean relative directories. Each needs its own package manifest and name. Names must be unique without regard to ASCII case. Do not use absolute paths, drive prefixes, empty components, `.`, `..`, wildcards or `vendor`. Symlinks anywhere along the workspace root, member directories, manifests, locks, sources, or vendor trees are rejected (`E0513`). Nested workspaces are invalid during directory traversal, under `vendor/`, inside packages, or overlapping outer members (explicit `<nested>/silex.toml` manifests strictly outside `vendor/`, packages, and all outer members may be formatted with `silexc fmt`). Members may depend on sibling workspace members via `[dependencies.<name>] workspace = true` (where `<name>` matches the target `[package].name` and is a valid module identifier) using a flat closure (`<= 256` total directed edges, `<= 256` regular `.sx` files per member, `<= 16 MiB` total captured bytes); workspace dependency targets cannot declare `vendor/` dependencies or root-only tables (`[config]`, `[policy_aliases]`, `[gpu]`, `[[ffi_imports]]`).

`check`, `test`, `lock` and `fmt` process members in ascending package-name order. Use `-p reader` or `--package reader` to select one exact name (required for `build`, `inspect`, `verify --manifest`, and `--diag=sarif`). For example, run `silexc build . -p reader --locked --emit=exe --no-cache` and `silexc verify out/reader --manifest silex.toml -p reader --json`. The compiler validates all members and per-edge capability grants before selection. A validation failure leaves every lock unchanged. Invalid workspaces, unknown names, direct invocation of a member with `workspace = true` dependencies outside its workspace, and builds/`inspect`/`verify` on a virtual manifest without `-p` give `E0513`.

For workspace `fmt` (expanded across members), give only the workspace directory or its manifest (or add `-p <name>` for one member). Mixing a workspace root/manifest or member directory with other inputs gives `E0513` (and preserves any `E0506` manifest diagnostics in mixed batches without writing any file). Explicit nested virtual workspace manifests (`<nested>/silex.toml`) inside a clean non-member, non-vendor, non-package directory are resolved as their own workspace after two-way canonical member-disjointness checks across all ancestors (`F-026`). Without `-p`, explicit regular `.sx` source files (single or mixed member/non-member batches) and strictly non-member directories (containing no manifest, member, or `vendor/` tree) inside a virtual workspace format directly with bounded per-member/operand traversal limits (`64` depth, `16,384` entries, `4,096` files, `64 MiB` total bytes). Explicit `.sx` files under `vendor/` inside a virtual workspace, directories containing workspace members or nested virtual workspaces, symlinked inputs (including trailing-slash directory symlinks such as `link/`), and directories named `*.sx` are rejected fail-closed. The formatter skips member `vendor/` directories.

For `--diag=sarif`, select one member with `-p` or `--package`, even if the workspace has only one member. For example, `silexc check . -p reader --diag=sarif` writes one SARIF document. Without a selection, the compiler reports `E0513` in one SARIF document.

With `--diag=json`, each dispatched member produces one JSON object per line. Each object has a top-level `member` string and the normal diagnostics or test fields. A workspace error before dispatch produces one ordinary diagnostic object.

## Offline executable verification

Run `silexc verify out/m --manifest silex.toml --json`. The command reads the image once and never executes it. Supply the exact root manifest. A project with dependencies needs a matching `silex.lock` and vendor tree. The default target is the host. Use `--target` to check Linux x86-64 or AArch64 ELF, or macOS ARM64 Mach-O, from another supported host.

The JSON success report includes `verified`, `assurance`, `executable`, `sha256`, `target`, `manifest`, `authorized_units`, `linked_units`, `policy_sha256`, `sandbox_policy_sha256` and `import_count`. Digests use lowercase hexadecimal. The sandbox digest is JSON `null` without a sandbox. A linked unit needs a complete shim set and a matching grant. Args, Clock, Rng, Sandbox, Thread and Stdio must match exactly. Other authorized units can be absent. Use the member manifest for a workspace build. The verifier checks the read-only policy and runtime index even after stripping local symbols. Missing, duplicate, malformed or unauthorized policy records and unknown `__silex_*` helpers give `E0607`.

The default assurance is `structural_trusted_compiler`. This check assumes a trusted compiler. It cannot establish the origin of machine instructions. Supply a digest from a trusted source with `--expected-sha256` for `digest_pinned_structural` assurance.

On failure, `--json` returns `verified: false`, a short `error_code` and a `message`. Use `--diag=json` alone for the corresponding full diagnostic. If both flags are present, the verification report takes precedence.

| Code | Cause |
|---|---|
| `E0506_INVALID_MANIFEST` | Missing, symlinked (without `-p`), or invalid manifest, vendor graph, lock or dependency grant. The `lock` command retains `E0503` for root-only grants. |
| `E0513_INVALID_WORKSPACE` | Invalid virtual workspace manifest, missing `-p`, unknown member, cycle, symlink (with `-p` or workspace member/root), vendored `.sx` inside virtual workspace, or closure/traversal cap violation. |
| `E0603_CODEGEN_ERROR` | Backend or toolchain failure, including a Clang version below 16 for `--cpu-profile=x86-64-vnni-int8` or below 18 for `--cpu-profile=x86-64-avx512-vnni`. |
| `E0604_UNSUPPORTED_TARGET` | Unsupported target or incompatible grants, including a CPU profile with `--dev`, freestanding output, a boot image or a different target (`x86-64-vnni-int8` and `x86-64-avx512-vnni` require `x86_64-unknown-linux-gnu`), Stdio without Sandbox, WASM `--emit=mlir` failures, unsupported SPIR-V packed `v8bf16`/`v4i32` ops, invalid `--boot-format=igvm` / `--boot-tee` combinations (including IGVM with final-op `pio_*`), boot windows without a boot format, non-freestanding or non-`x86_64-unknown-none-elf` `tee_*` intrinsics (including `tee_tdcall_rtmr_extend`, `tee_tdx_mmio_{read,write}_{u8,u16,u32,u64}` and `tee_snp_mmio_{read,write}_{u8,u16,u32,u64}`), an invalid `--boot-vcpus` value, `fs_read_enclave_strict` on freestanding or WebAssembly targets, CPU/TEE intrinsics under GPU targets (`ptx`/`spv`/`spv-bin`), and SPIR-V floating-point addition or multiplication when the serializer cannot enforce separate rounding. |
| `E0607_BINARY_VERIFY_FAILED` | Invalid image, wrong architecture, unauthorized import or shim, missing or changed policy bytes, a CPU profile that differs from the embedded startup flags (`1 << 12` for `x86-64-vnni-int8`, `1 << 13` for `x86-64-avx512-vnni`), or digest mismatch. An unstripped executable must contain exactly the runtime and CPU guard symbols that its profile and grants require. For a stripped executable, the verifier can check only that the symbols still present belong to that set. |

## Native executables

Grant `"Args"` under `[policy]` to read user arguments with `cap_args(root)`, `args_count` and `args_copy`. Hosted checks and executable builds support this grant. Other build targets give `E0604`. Package and workspace tests can run when a manifest declares Args. A test that calls `cap_args` gets `E0503`. `test --allow-caps=Args` gives `E0506`. See [argument limits and errors](SPEC.md#bounded-process-arguments-m80).

Run `silexc build --no-cache --emit=exe --out out m.sx` to create `out/m`. Add `--release` for LLVM. A package uses its package name. The target must match the host. Use one `fn main(sink root: RootCap)` with an `i32` or unit result. Unit returns exit status zero. The compiler supplies the root token and keeps other Silex functions local. User C imports are forbidden in executables.

For hosted `build --emit=exe`, `--diag=json` includes a `host_stack` array. Each entry gives the source name (`entry`), a `thread` flag, `frame_bytes` and `max_call_chain_bytes`. Thread totals include the trampoline. A recursive chain is `"unbounded"`. Use `--verbose` to print the totals on stderr. These estimates use IR before optimization and exclude host library frames. The existing `--max-stack-bytes` option enforces a separate hard limit where supported.

The compiler checks each native I/O operation and its policy against the source function, the package manifest and dependency grants before it combines modules. The executable link bypasses the object cache. The compiler links only the required runtime units. For `obj` and `lib`, the host supplies the matching [file](../crates/silex-codegen-mlir/src/silex_rt_fs.c), [network](../crates/silex-codegen-mlir/src/silex_rt_net.c) and [reactor](../crates/silex-codegen-mlir/src/silex_rt_reactor.c) objects. A user C export that replaces a runtime import gives `E0505`. Native I/O operations require a hosted target (`E0604`). They cannot use `--max-stack-bytes` because the compiler cannot measure host library frames (`E0606`).

The final check requires a dynamic PIE with the system loader, approved libraries, startup code and imports. It rejects runtime search paths. It verifies the linked runtime class and the exact bytes published with mode `0755`. It does not inspect machine instructions or recover root strings from the executable. Source and IR checks enforce the root, mode and network policy. The pinned C code enforces path confinement and checks [network endpoints](SPEC.md#native-networking-and-reactor). See [native file access](SPEC.md#native-file-access).

Use `silexc check` to check [process and sandbox policies](SPEC.md#native-processes-and-startup-confinement). Use `silexc build --emit=exe` to run them. Freestanding builds, WASI and separate object or library output give `E0604`. Hosted tests with `--allow-caps` install Sandbox in each child before it calls the test. The same error applies to a process grant with writable file access or to a sandbox with process or network access anywhere in the package graph. Only the root manifest can declare `Sandbox` or `Stdio` (`E0503`). `Stdio` requires `Sandbox` (`E0604`).

The compiler checks the process and sandbox objects against separate import lists. It checks the pinned executable path in IR and the sandbox descriptor in the linked image. A mismatch fails verification. By default, a sandboxed program redirects all standard streams to `/dev/null`. With `Stdio`, it retains FIFO input and output only. Exit status 126 indicates that startup confinement failed before the program could run.

Use `silexc check` or `silexc inspect --json` to check [structured threads](SPEC.md#structured-threads-and-enclave-atomics). Build with `--emit=exe`. The compiler checks each worker, its private trampoline and the exact transfer layout. A binary verification failure gives `E0607`. The thread runtime exits with status 125 on a spawn or join failure.

A missing `Thread` grant gives `E0503`. An invalid worker signature gives `E0202`. A handle escape gives `E0201`. Join each handle once on each returning path (`E0301` through `E0304`). Access to a borrowed channel before join gives `E0204`. C exports cannot use handles (`E0601`) or replace thread runtime imports (`E0505`). Atomic storage must keep its memory space. A space mismatch, enclave CAS or DMA transfer into enclave data gives `E0401`. A secret flow to host data or a secret decision to spawn or join gives `E0412`. Use `--diag=json` for structured diagnostics.

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Success (no errors; `fmt --check` found no differences) |
| `1` | Verification, compilation, test, or formatting-check failure |
| `2` | Invalid CLI usage, unknown flag/command/error code, or formatter I/O/syntax error |

## Package Manifest (`silex.toml`) & Lockfile (`silex.lock`)

Packages declare metadata and explicit capability grants in `silex.toml`:

```toml
[package]
name = "wasi_fs_relay"
version = "1.0.0"

[policy]
capabilities = ["Fs[ReadOnly, Root(\"/in\")]", "Fs[ReadWrite, Root(\"/out\")]"]
```

- Package builds use the local `[package]` name for archives, headers and capability manifests. Use one or more ASCII letters, digits, underscores or hyphens. An invalid or empty name gives `E0509`. If the name is absent, the compiler uses the directory name. An explicit `--pkg-name` or `--name` takes priority. For `--emit=exe`, an explicit name is literal. Use ASCII letters, digits, periods, underscores and hyphens. Empty names, a single period, `..` anywhere and path separators are invalid. JSON reports the absolute `artifact_path` and `--verbose` prints it. Library and header names use underscores for hyphens. The aliases `staticlib` and `c-header` select `lib` and `header`.
- Each package must authorize its own capabilities in `[policy]`. A locked dependency edge can grant a service capabilities that the root package does not hold. See [Locked service grants](SPEC.md#locked-service-grants).
- `silexc lock` writes `silex.lock` for offline flat vendored dependency graphs.
- Pass `--locked` in CI and release builds to verify that `silex.lock` matches the sources on disk.

See [flat dependencies, configuration and tests](SPEC.md#flat-dependencies-configuration-and-tests-m69) for multiline arrays, per-edge scope checks, root configuration and explicit alias forwarding. Missing or mismatched config keys give `E0512`. A missing clock or entropy token gives `E0502`. A denied manifest or dependency grant gives `E0503`. A host buffer passed to `rng_fill_enclave` gives `E0401`. Cycles and invalid executable names give `E0506`.

## Stability Policy (`v2.x`)

- **Language syntax:** Core syntax for modules, MVS modes, linear types, memory spaces, capabilities, traits/associated types, refinements, `forall` range contracts, and `decreases` is stable across `v2.x`.
- **Machine-readable schemas (`schema_version: 1`):**
  - `--diag=json` (diagnostics) — schema version `1`
  - `--diag=sarif` — SARIF `2.1.0` with UTF-16 columns
  - `inspect --json` — schema version `1`
  - `verify --json` — schema version `1`
  - Test results & capability manifests — schema version `1`
- **Error codes:** Numeric prefixes (`E0101`–`E0903`) and code identifiers are stable within `v2.x`. New checks add new codes rather than reusing retired numbers.
- **Rust MSRV:** `1.96` (edition 2024). Bumping MSRV is treated as a minor-or-major release note item.

Human diagnostics show a `help:` line when the JSON field `suggested_fix` has a value. A mutable slice binding (`E0201`) suggests `let`. An unconsumed linear struct (`E0301`) suggests destructuring or transfer to a sink parameter. A move without `sink` (`E0112`) suggests the missing prefix.

## Error Code Reference (`E01xx`–`E09xx`)

Generated directly from `ErrorCode::ALL` in `crates/silex-diag/src/lib.rs` (109 error codes + 2 warning codes = 111 total codes). Run `silexc --explain <CODE>` to inspect any entry from the CLI.

| Code | Obligation Kind | Explanation |
|---|---|---|
| `E0101_INVALID_UTF8_BOM` | `syntax` | Remove the byte order mark and save as UTF-8. |
| `E0102_UNEXPECTED_TOKEN` | `syntax` | Check the syntax at the indicated token. |
| `E0103_UNTERMINATED_LITERAL` | `syntax` | Close the literal or block comment. |
| `E0104_INVALID_ESCAPE` | `syntax` | Use a supported escape sequence. |
| `E0105_INVALID_INT_LITERAL` | `syntax` | Check the integer digits, range and suffix. |
| `E0106_EXPECTED_ITEM` | `syntax` | Supply a module declaration or a valid top-level item. |
| `E0107_EXPECTED_EXPR` | `syntax` | Supply an expression at this position. |
| `E0108_EXPECTED_TYPE` | `syntax` | Supply a valid type here. |
| `E0109_RESERVED_GPU_SPACE` | `syntax` | Check the GPU space annotation. |
| `E0110_NESTED_MEMORY_SPACE` | `syntax` | Put the memory space on the outer type only. |
| `E0111_EXPECTED_PATTERN` | `syntax` | Supply a binding or match pattern. |
| `E0112_INVALID_CALL_ARG_MODE` | `syntax` | Use a call mode supported by the parameter. |
| `E0113_NESTING_LIMIT_EXCEEDED` | `syntax` | Reduce nesting or split the expression. Parser and AST depth are limited to 128. |
| `E0201_SECOND_CLASS_FORBIDDEN` | `mvs_alias` | Keep borrowed views within their permitted scope. |
| `E0202_TYPE_MISMATCH` | `type` | Make the expression type agree with the expected type. For `par_for_chunks`, check the worker signature, nonzero output element size and extra argument limits. |
| `E0203_ALIAS_CONFLICT` | `mvs_alias` | Separate overlapping borrows before mutation. |
| `E0204_BORROWED_MUTATION` | `mvs_alias` | End the live borrow before changing its root or closing a snapshot. |
| `E0205_MUT_SLICE_FROM_IMMUT` | `mvs_alias` | Create a mutable slice from writable storage. |
| `E0206_SECOND_CLASS_ASSIGN` | `mvs_alias` | Do not store a borrowed view in this location. |
| `E0207_BORROW_OUTLIVES_ROOT` | `mvs_alias` | Keep the root alive for the entire borrow. |
| `E0208_UNKNOWN_IDENT` | `type` | Declare or import the identifier before use. |
| `E0209_MONO_DEPTH_EXCEEDED` | `type` | Reduce recursive generic specialization. |
| `E0210_NON_EXHAUSTIVE_MATCH` | `type` | Add arms for all remaining cases. |
| `E0211_INVALID_PLACE` | `type` | Use an addressable value here. |
| `E0212_IMMUTABLE_ASSIGN` | `type` | Use a mutable binding for assignment. |
| `E0213_NOT_COPY` | `type` | Move the value or use a copyable type. |
| `E0214_INVALID_CONST` | `type` | Supply a valid compile-time constant. |
| `E0215_ARG_COUNT_MISMATCH` | `type` | Match the argument count to the declaration. |
| `E0216_INVALID_TRY_CONTEXT` | `type` | Use ? only with a compatible return type. |
| `E0217_TYPE_MISMATCH` | `type` | Check the constructor and its type arguments. |
| `E0218_ALIAS_CONFLICT` | `mvs_alias` | Give GPU launch arguments disjoint storage. |
| `E0219_GPU_DATA_RACE` | `mvs_alias` | Prove GPU global accesses disjoint launch-wide and shared accesses disjoint within each barrier epoch. |
| `E0220_IMPORT_CYCLE` | `type` | Break the cycle in the module imports. |
| `E0221_PRIVATE_ITEM` | `type` | Export the item with pub before importing it. |
| `E0222_UNKNOWN_MODULE` | `type` | Check the module path and package sources. |
| `E0223_UNKNOWN_IMPORT_SYMBOL` | `type` | Check the spelling of the imported declaration. |
| `E0224_TEST_SIGNATURE` | `type` | Use a test with no parameters or one shared RootCap and a unit result. |
| `E0225_INVALID_ARENA_CAPACITY` | `type` | Use a supported constant arena capacity and a nonempty zero-valid Copy element with accessible fields and alignment at most 16. |
| `E0226_TRAIT_ORPHAN_IMPL` | `type` | Implement a trait on a nominal type in the module that defines the trait or type. |
| `E0227_TRAIT_IMPL_OVERLAP` | `type` | Remove overlapping implementations. Alias expansion and generic substitution must leave one matching impl. |
| `E0228_TRAIT_CONTRACT_MISMATCH` | `type` | Satisfy every bound and match all method names, parameter modes, types, spaces, refinements and capabilities exactly. |
| `E0229_MISSING_ASSOC_TYPE` | `type` | Use a unique declared associated type and a supported projection. |
| `E0230_UNKNOWN_ASSOC_TYPE` | `type` | Use a unique declared associated type and a supported projection. |
| `E0231_DUPLICATE_ASSOC_TYPE` | `type` | Use a unique declared associated type and a supported projection. |
| `E0232_AMBIGUOUS_ASSOC_TYPE` | `type` | Use a unique declared associated type and a supported projection. |
| `E0233_UNSUPPORTED_ASSOC_PROJECTION` | `type` | Use a unique declared associated type and a supported projection. |
| `E0234_ASSOC_TYPE_MISMATCH` | `type` | Use the associated type required by the trait bound. |
| `E0235_BUILTIN_TRAIT_FORBIDDEN` | `type` | Remove the user declaration or implementation of the compiler-owned `Copy` trait. |
| `E0236_INVALID_DYN_TRAIT` | `type` | Use 1 to 64 distinct concrete implementations. Check receiver signatures and associated types for agreement. |
| `E0237_GPU_BARRIER_DIVERGENCE` | `mvs_alias` | Invoke GPU barriers and warp collectives only under workgroup-uniform control flow with valid warp parameters. |
| `E0238_GPU_SHARED_BUDGET` | `mvs_alias` | Keep total `@gpu_shared` workgroup SRAM allocations within the configured kernel budget. |
| `E0301_LINEAR_NOT_CONSUMED` | `linear_state` | Consume the linear value on every exit. |
| `E0302_LINEAR_USE_AFTER_MOVE` | `linear_state` | The value has moved. Use its new owner. |
| `E0303_LINEAR_OVERWRITE` | `linear_state` | Consume the previous value before assignment. |
| `E0304_LINEAR_BRANCH_MISMATCH` | `linear_state` | Consume the same linear values on all branches. |
| `E0306_LINEAR_SHADOW` | `linear_state` | Consume the live binding before shadowing it. |
| `E0307_LINEAR_IN_NON_LINEAR` | `linear_state` | Declare the container linear or remove its linear field. |
| `E0308_PRIVATE_FIELD` | `linear_state` | Access the field through its defining module. |
| `E0309_LINEAR_UNUSED_EXPR` | `linear_state` | Bind and consume the linear result. |
| `E0310_LINEAR_ARRAY_UNSUPPORTED` | `linear_state` | Use a supported container for linear values. |
| `E0311_LINEAR_PARTIAL_MOVE` | `linear_state` | Move the entire linear value. |
| `E0401_SPACE_MISMATCH` | `memory_space` | Use compatible memory spaces for this operation. |
| `E0406_SPACE_ON_TYPE_PARAM` | `memory_space` | Apply the space to a concrete outer type. |
| `E0412_SPACE_LEAK` | `memory_space` | Data would escape its protected memory space. Keep it in that space or use an authorized transfer. |
| `E0414_DMA_DIRECT_ACCESS` | `memory_space` | Use the supported DMA access operation. |
| `E0415_GPU_HOST_DEREF` | `memory_space` | Use an explicit transfer before host access to GPU data. |
| `E0416_KERNEL_FORBIDDEN_OP` | `memory_space` | Check the kernel signature and permitted operations. |
| `E0417_GPU_CONFIDENTIAL_REQUIRED` | `memory_space` | Use confidential GPU authority for enclave data. |
| `E0501_CAP_FORGE` | `capability` | Obtain authority from a valid capability source. |
| `E0502_MISSING_CAP` | `capability` | Pass the required capability explicitly. |
| `E0503_MANIFEST_CAP_DENIED` | `capability` | Check the capability grant in the package manifest. |
| `E0504_UNTRUSTED_FFI` | `capability` | Bind the external function to a trusted FFI declaration. |
| `E0505_FFI_SYMBOL_COLLISION` | `capability` | Use distinct names for external symbols. Do not replace an active runtime import. |
| `E0506_INVALID_MANIFEST` | `capability` | Correct the package manifest at the indicated field. |
| `E0507_CAP_ESCALATION` | `capability` | Attenuation must preserve or reduce authority. |
| `E0508_CAP_UNAUTHORIZED` | `capability` | The build policy does not authorize this capability. |
| `E0509_INVALID_CAP_POLICY` | `capability` | Check policy arguments, their canonical order and the package name. |
| `E0510_FS_CAP_MISMATCH` | `capability` | Use the exact file handle root and mode. Writes require ReadWrite. A snapshot requires ReadOnly and keeps the same root. |
| `E0511_NET_CAP_MISMATCH` | `capability` | Use a matching network policy with an explicit host and port for restricted native operations. |
| `E0512_INVALID_CONFIG` | `capability` | Use a literal key with a matching value in the root config table. |
| `E0513_INVALID_WORKSPACE` | `capability` | Use a valid virtual `[workspace]` manifest with clean, unique, confined member directories. |
| `E0601_ABI_FORBIDDEN_TYPE` | `abi` | Use a type supported by the C ABI. |
| `E0602_REPR_C_PADDING` | `abi` | Make C layout padding explicit. |
| `E0603_CODEGEN_ERROR` | `abi` | Check the backend diagnostic and target configuration. Use Clang 16 or later for `--cpu-profile=x86-64-vnni-int8` and Clang 18 or later for `--cpu-profile=x86-64-avx512-vnni`. |
| `E0604_UNSUPPORTED_TARGET` | `abi` | Select a supported target and compatible grants. Use a CPU profile only with hosted release output for its target. Proc, Sandbox, Stdio and Thread require hosted executable output. |
| `E0605_CODEGEN_ERROR` | `abi` | Check GPU dispatch, target support and validator tools. |
| `W0601_LARGE_HOST_STACK` | `abi` | The estimated stack exceeds 6,291,456 bytes for main or 1,572,864 bytes for a spawned thread. This warning does not stop the build. Reduce local storage or increase the available stack. |
| `E0606_STACK_BUDGET_EXCEEDED` | `abi` | For `par_for_chunks`, the hard call chain limits are 1,572,864 bytes for parallel and spawned workers and 6,291,456 bytes for hosted entry points that reach the call. Unknown or recursive chains fail. The thread argument block and result each have limits of 65,536 bytes and 4,096-byte alignment. Static stack usage exceeds the budget or cannot be bounded. Remove recursion and calls to external functions, reduce local allocations, or increase --max-stack-bytes. The default is 4096 bytes on 32-bit targets and 16384 bytes on 64-bit bare-metal targets. The estimate reserves 256 bytes per function for sequential memory move, arena clear, zeroize, constant-time and DMA helpers, and for 64-bit division or remainder on 32-bit targets. Freestanding ELF builds also check call chains with measured frames from `.stack_sizes` and stack realignment padding. Allow additional space for interrupts and runtime code. |
| `E0607_BINARY_VERIFY_FAILED` | `abi` | Native verification failed. Check the target, CPU profile, capability grants, symbols, archive index and executable loader. Only standard startup code is allowed. No artifacts were published. |
| `E0608_NATIVE_RT_LINK_FAILED` | `abi` | Check the native Clang toolchain, SDK and runtime link. |
| `E0609_BOOT_IMAGE_LINK_FAILED` | `abi` | Check freestanding ELF sections, relocations, undefined symbols, and boot memory limits. |
| `W0701_VACUOUS_REQUIRES` | `refinement` | The `requires` preconditions are statically contradictory across every concrete instance (vacuously satisfiable proof). This warning does not stop the build; fix or remove the contradictory precondition. |
| `E0701_REFINEMENT_TIMEOUT` | `refinement` | Simplify the refinement to fit the proof budget. |
| `E0702_REFINEMENT_UNPROVEN` | `refinement` | Establish the required predicate on every path. |
| `E0703_REFINEMENT_INVALID_PREDICATE` | `refinement` | Use a supported refinement expression. |
| `E0704_CONTRACT_BOUNDARY_FORBIDDEN` | `refinement` | Remove the contract from this boundary or use explicit returns. |
| `E0705_LOOP_INVARIANT_ENTRY` | `refinement` | Establish the invariant before entering the loop. |
| `E0706_LOOP_INVARIANT_PRESERVATION` | `refinement` | Restore the invariant before continuing the loop. |
| `E0707_DECREASES_DESCENT` | `refinement` | Prove strict unsigned descent without wraparound on every loop back edge and direct recursive call. |
| `E0708_UNSUPPORTED_RECURSION_DESCENT` | `refinement` | Use a concrete function with direct recursion on the same instance. |
| `E0801_COMPTIME_FUEL_EXCEEDED` | `type` | Reduce the work done during constant evaluation. |
| `E0802_COMPTIME_FORBIDDEN_OP` | `type` | Remove operations forbidden during constant evaluation. |
| `E0803_COMPTIME_TRAP` | `type` | Check constant operands for arithmetic traps. |
| `E0804_COMPTIME_CYCLE` | `type` | Break the cycle in constant evaluation. |
| `E0805_GENERIC_INSTANTIATION_LIMIT` | `type` | Reduce the number of generic instantiations. |
| `E0806_GENERIC_FFI_FORBIDDEN` | `abi` | Expose a concrete function at the FFI boundary. |
| `E0807_INVALID_LAYOUT_ATTR` | `abi` | Check the representation and alignment attributes. |
| `E0808_INVALID_ATOMIC_ORDER` | `type` | Choose a memory order valid for this atomic operation. |
| `E0901_FMT_INVALID_INPUT` | `syntax` | Correct the source syntax before formatting. |
| `E0902_FMT_AST_MISMATCH` | `syntax` | Formatting did not preserve the syntax tree. Report this formatter bug. |
| `E0903_FMT_IO_ERROR` | `syntax` | Check format arguments, permissions and paths. Symlinks are forbidden. |
