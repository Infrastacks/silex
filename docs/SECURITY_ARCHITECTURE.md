# Silex Security Architecture

This document defines the Silex threat model, what `silexc` proves at compile time, what remains inside the runtime trust boundary, and the security guarantees of the compiler toolchain itself.

## 1. Threat Model

Silex is designed for systems software that processes untrusted inputs alongside sensitive data (confidential compute enclaves, crypto verifiers, protocol parsers, bare-metal drivers, and sandboxed WebAssembly modules). It defends against:

- **Memory corruption & aliasing bugs** (use-after-free, dangling borrows, overlapping mutable references, out-of-bounds indexing).
- **Resource leaks & protocol state skips** (forgotten closes, nonce reuse, unconsumed linear obligations).
- **Silent data exfiltration across memory domains** (passing `@enclave` secrets to `@host` or `@dma_shared` outputs without authorized transfer).
- **Ambient authority abuse** (libraries or agent-generated helpers quietly accessing files, clocks, entropy, network, GPUs, or unsafe code).
- **Supply-chain drift** (unpinned dependencies, unverified native objects/archives, unauthorized WASM imports).

## 2. Compile-Time Guarantees vs. Runtime Trust Boundaries

| Property | Compile-Time Guarantee (`silexc`) | Runtime Trust Boundary |
|---|---|---|
| **Ownership & aliasing** | MVS modes (`let`/`inout`/`sink`/`copy`), non-escaping borrows, disjoint `inout` checks | Downstream C callers honoring pointer validity & disjointness across `export "C"` |
| **Linear obligations** | Exact-once consumption across all branches, early returns, and `?` | FFI wrappers that receive linear handles across the boundary |
| **Memory spaces** | `@host` / `@enclave` / `@dma_shared` / `@gpu` flow enforcement; DMA direct-access prohibition (`E0414`) | Physical TEE hardware isolation, MMU mappings, and coherent RAM configuration |
| **Capabilities** | Explicit `cap` token passing, monotonic `attenuate`, manifest & lockfile policy enforcement | Host OS, TEE runtime, or WASI launcher providing the underlying capability |
| **WASI root confinement** | `WasiFd[Root("/in")]` type-checked across calls; exact root matching with `cap Fs` | WASI launcher isolating preopen directories, rights, and symlinks; host preserving guest linear memory |
| **Refinements & contracts** | Decidable `requires`/`ensures`, loop invariants, `@host` `forall` range checks, `decreases` descent | C ABI callers validating runtime inputs before calling `export "C"` wrappers |
| **Stack bounds** | Static call-chain estimate on bare-metal and 32-bit WASM (`E0606`) | Machine code prologue, interrupt frames, and external runtime helper stack usage |
| **GPU kernels** | Disjoint launch arguments (`E0218`), kernel op restrictions (`E0416`), confidential GPU gate (`E0417`), static race checking (`E0219`), uniform barrier divergence (`E0237`), `@gpu_shared` SRAM budget (`E0238`), and lockstep `--gpu=sim` race checks | GPU drivers, hardware attestation and physical SRAM isolation |

## 3. Binary Verification

### Native Object & Archive Verification (`native_verify`)
Before publishing any native `.o` or `lib*.a`, both Cranelift and LLVM/MLIR backends verify the output against the expected target and symbol set (`E0607_BINARY_VERIFY_FAILED`):

- Target object format (ELF32, ELF64, or ARM64 Mach-O) matches the requested triple.
- Public exports and undefined imports match the declared program and permitted runtime helpers.
- Constructors and disallowed linker directives are rejected.
- Failed verification prevents artifact publication.

### WebAssembly Verification (`wasm_verify`)
On `wasm32-unknown-unknown` and `wasm32-wasip1`:

- `wasm32-unknown-unknown` modules must have **zero imports**.
- `wasm32-wasip1` modules may import only the exact `wasi_snapshot_preview1` functions and signatures authorized by the program's typed calls and `silex.toml` grants (`Clock`, `Rng`, `Fs`).
- `wasm_verify` checks lowered `(operation, root)` pairs against typed HIR calls and package grants. It does not recover roots from arbitrary third-party WASM integers.

## 4. Cache and Tool-Hash Trust Boundary

`silexc` provides two opt-in local caches for developer iteration:

1. **Check cache (`silexc check --cache-dir` / `SILEX_CACHE_DIR`):** Stores canonical clean-pass records keyed by SHA-256 over sources, manifest, lockfile, embedded core, compiler build fingerprint, target layout, and flags.
2. **Clang object cache (`silexc build --release --cache-dir`):** Reuses only the Clang LLVM-IR-to-object step. Every build still runs full source admission, type/MVS/linear/space/capability checking, refinement solving, IR lowering, archiving, and binary verification. `build` ignores `SILEX_CACHE_DIR` and bypasses the cache whenever `LD_*` or `DYLD_*` environment variables are set.

To accelerate hashing of large Clang binaries, the object cache keeps a tool-hash sidecar record (`<sha256(path)>.sha256`) keyed by `(resolved_canonical_path, dev, ino, size, mtime_ns, ctime_ns)`:
- Opens the binary once and verifies matching `fstat` metadata before and after hashing.
- Refuses to cache records for files smaller than **1 MiB** (wrapper scripts are always hashed directly) or with a `ctime` newer than **2 seconds**.
- Requires owner-only regular files (mode `0600`) in an owner-only directory (mode `0700`); rehashes on any malformed, unreadable, or mismatched record.

> **Trust boundary:** SHA-256 detects accidental corruption only. Processes running under the **same OS account** can modify cached objects, verification records, and tool-hash sidecars.
>
> **Mandatory rule for evidence builds:** Release, CI, signing, and oracle evidence runs MUST disable cache reads by passing `--no-cache` to every `silexc` invocation and setting `SILEX_CACHE_DIR=""`. Keep warm-cache measurements strictly separate.

## 5. Compiler Implementation Safety (`#![forbid(unsafe_code)]`)

All **10 compiler workspace crates** enforce `#![forbid(unsafe_code)]` both in their crate root (`src/lib.rs` / `src/main.rs`) and via `[workspace.lints.rust] unsafe_code = "forbid"` inherited by `[lints] workspace = true` in every member `Cargo.toml`:

`silex-diag`, `silex-ast`, `silex-parser`, `silex-typeck`, `silex-codegen-cranelift`, `silex-refine`, `silex-ir`, `silex-codegen-mlir`, `silex-fmt`, `silexc`.

This guarantee is scoped strictly to the 10 Silex compiler workspace crates. External dependencies in `Cargo.lock` (44 pinned crates), system toolchains (Clang, LLD, `wasm-ld`, MLIR/GPU validators), and generated native/WASM code linked into host runtimes have their own trust boundaries.


### GPU shared memory

The compiler clears all shared storage before kernel work and on normal completion. Each workgroup synchronizes before the exit wipe. Hardware faults, device resets and host cancellation can interrupt the wipe. The driver or runtime must clear residual SRAM before it assigns the device to another tenant. The simulator checks only the paths and launch sizes that it executes.

## 6. Embedded `std.tls`, Offline CRL, Workspace `fmt`, `MmapRo`, `par_for_chunks`, CPU Guards & Hardening (v2.6.0–v2.8.0)

- **`std.tls` close lifecycle & peer identity:** Calling `tls_close()` immediately disables `tls_peer_leaf_sha256`, `tls_peer_leaf_der`, `tls_peer_spiffe_id`, and `tls_peer_anchor_index`, clears pending KeyUpdate replies, and causes subsequent `tls_write`/`tls_key_update`/handshake polls to return a non-destructive `TlsStep::Failed(TlsError::State)` without wiping queued TX bytes or live traffic keys. Callers must drain queued TX and call `tls_close()` again to emit `close_notify`, and must call `tls_secrets_wipe` + `tls_secrets_drop` on early teardown. `tls_peer_anchor_index` is valid only relative to the immutable trust bundle configured for that handshake (`0` covers both unauthenticated/closing/failed states and anchor positions `>= 5`).
- **Offline RFC 5280 DER CRL & Authenticated Metadata (`x509_verify_crl`, `x509_verify_crl_with_meta`, `x509_verify_crl_issuer`):** All three entrypoints verify CRL signatures before returning `Ok` and enforce bounded parsing (`<= 64 KiB`, `<= 1,024` entries, `<= 16` extensions), rejecting `2.5.29.27`, `2.5.29.28`, entry `2.5.29.29`, critical/duplicate extensions, and malformed `cRLNumber` (`2.5.29.20`). `Ok` proves only a valid signature by the caller-supplied issuer within `[thisUpdate, nextUpdate]`: callers MUST independently authorize `issuer_der` (via pin or validated chain) and persist `(has_crl_number, crl_number)` atomically per issuer and scope across restarts (treating `has_crl_number == false` as absent, never zero, and rejecting present-to-absent downgrades). `x509_verify_crl_issuer` enables startup/reload validation of a v3 CA (`BasicConstraints.cA = true` + explicit `KeyUsage` with `keyCertSign` and `cRLSign`) + CRL without a leaf cert, but never waives runtime leaf checks (including leaf `2.5.29.31` rejection).
- **Workspace `silexc fmt` confinement:** `admission::confined` normalizes trailing slashes and `.` components before component-wise `symlink_metadata` checks and applies one unified root-owned macOS system-alias check (`/tmp`, `/var`, `/etc` → `/private/...`) in both ancestor and leaf positions. Explicit nested virtual workspace manifests (`<nested>/silex.toml`) format only when outside `vendor/`, outside packages, and canonically disjoint (two-way via `admission::confined`) from every outer workspace member across all ancestors; directory operands and `vendor/` paths remain rejected fail-closed (`E0513`).
- **Sandboxed-program startup anti-dump & constant-time machine-code gate (M93, M97):** Programs built with `cap Sandbox` execute `setrlimit(RLIMIT_CORE, {0, 0})` on both Linux and macOS and `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` on Linux inside `__silex_sandbox_init` **before** Landlock/seccomp/Seatbelt confinement (zero seccomp/Seatbelt allowlist widening; failures abort with exit `126`). Scope boundary: because `cap Sandbox` excludes `Net` and `Proc`, non-sandboxed network daemons do not inherit `__silex_sandbox_init` automatically and must configure host core-dump suppression operationally; macOS provides `RLIMIT_CORE=0` only (no Linux `PR_SET_DUMPABLE` equivalent); swap encryption/disablement remains an operational host control. Separately, CI verifies compiled `--release` object disassembly of `__silex_ct_eq_u64`, `__silex_ct_select_u64`, and `__silex_ct_eq_bytes` across `baseline`, `x86-64-v3`, and `armv8-dotprod` for branch freedom, zero divisions, and zero out-of-body transfers (`m93_ct_antidump_refine`, `m97_simd_isa_parity`).
- **Capability-gated read-only snapshot mapping (`MmapRo`, M95) & Linux seccomp `PROT_EXEC` denial:** `fs_mmap_ro` consumes an already-confined `FileHandle[ReadOnly, Root(p)]` and loads an **immutable-after-load private anonymous snapshot** (`mmap(PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS)` → chunked `pread` capped at `0x7ffff000` bytes per call for `>= 2 GiB` Darwin compatibility → `EINTR`-retried trailing 1-byte growth probe → `mprotect(PROT_READ)` → unconditional `close(fd)`, rejecting `fd < 3` without closing 0–2 and terminating via `_exit(126)` on unexpected `munmap` failure). Using an anonymous sealed snapshot rather than a file-backed `mmap` preserves `silex-refine`'s immutable-slice assumption and eliminates asynchronous `SIGBUS` (honest boundary: an external same-size overwrite *during* the initial `pread` loop could produce a mixed snapshot, though once sealed it is permanently read-only). `mmap_as_slice` tracks ancestor and owner loans in `mvs.rs` (`E0204`/`E0203`/`E0207`). Linux seccomp-bpf replaces unconditional `mmap`/`mprotect` allowlist entries with BPF argument-inspection rules denying any `prot & PROT_EXEC != 0` call via `EPERM` on both `x86_64` and `aarch64`.
- **Zero-copy scoped multi-core parallelism (`par_for_chunks`, M96):** Gated by `cap Thread` (`E0503`), `par_for_chunks` enforces `thread_spawn`'s full worker predicate (rejecting polymorphic/kernel/`export "C"` workers, any `requires`/return/parameter `where` refinements, zero-sized `U`, capabilities including `cap Thread`, OS handles, atomics, scoped structs, linear types, and non-`@host` spaces, plus DMA taint propagation through `chunk_len` and `--gpu=sim` rejection). Workers use a dedicated 64-slot pool separate from `thread_spawn`'s 64-slot table (combined 128-pthread ceiling), disable pthread cancellation before reservation and across workers until every spawned worker has joined (terminating via `_exit(126)` on `pthread_join` failure), and enforce hard `E0606_STACK_BUDGET_EXCEEDED` budgets (`<= 1.5 MiB` per worker and per `thread_spawn` caller, `<= 6 MiB` for hosted `main`).
- **Guarded `--cpu-profile` ISA selection & undefined `llvm.*` symbol gate (M97):** Hosted executables compiled with `--cpu-profile=x86-64-v3` or Linux `--cpu-profile=armv8-dotprod` link a strictly baseline startup guard invoked **before `__silex_sandbox_init`** verifying the complete official x86-64-v2+v3 CPUID + `XGETBV(0)` feature set or Linux `getauxval(AT_HWCAP) & HWCAP_ASIMDDP` (`write` + `_exit(126)` on mismatch, with guard imports admitted in `native_verify` strictly for guarded profiles). Unguarded `--emit=obj`/`lib` artifacts require a compatible host CPU at link/runtime. `native_verify` unconditionally rejects any undefined `llvm.*`/`_llvm.*` symbol across ELF and Mach-O objects and executables.
- **Compiler TCB fuzzing, vacuous-`requires` detection & deterministic simulation (M98):** Post-parser `typeck`, `refine`, and `ir` passes enforce consistent 128-level depth limits on 32 MiB scoped threads (`E0113`) and checked arithmetic; `silex-refine` emits `W0701_VACUOUS_REQUIRES` only on proved contradiction via an isolated `vacuity_steps` counter; and `m98_fuzz_refine_sim` runs child-process-isolated crash/differential fuzzing (`SILEX_FUZZ_SEED`), benchmark mutation-to-fail contract oracles, and 32-seed `SILEX_SIM_SEED` fault-injection across `std.tls` (including mTLS clock pinning), `std.http`, and `std.crypto.x509`.
- **GPU runtime ABI v2 & host-C CUDA Driver API backend (M100–M101):** `include/silex_gpu_rt.h` (`SILEX_GPU_RT_ABI_VERSION 2u`) serializes every call under a single-process mutex (multi-tenant isolation requires separate OS processes) and requires compiler-emitted line-anchored `// silex.abi.v2` signatures + consecutive `.param .u64 arg0..argN` (hand-written/untrusted PTX that lies in its signature comment is outside compiler-verified safety). `runtime/silex_gpu_rt_cuda.c` requires a compile-time absolute `SILEX_CUDA_DRIVER_PATH` verified before `dlopen(..., RTLD_NOW | RTLD_LOCAL)`, rejects `REAL + CONFIDENTIAL` unconditionally with `SILEX_GPU_ERR_ATTESTATION_REQUIRED` in `v2.8.0`, zeroes allocations before return, wipes synchronously before `cuMemFree_v2`, and permanently poisons + quarantines any session whose drain, sync, wipe, context-pop, or context-fatal driver call fails (skipping `cuMemFree_v2` and `cuCtxDestroy_v2` through `rt_shutdown`; OS process exit reclaims quarantined device memory). Scope boundaries: verified on macOS/Linux via mock `libcuda` (not physical-GPU hardware-tested), transitive `libcuda` loads remain outside Silex's loader control, and `silex_gpu_rt_cuda.c` cannot start under `cap Sandbox` (`PROT_EXEC`/GPU `ioctl` blocked).
- **PVH uncached MMIO, boot DMA, `pio_*`, `core.virtq` & sealed `std.tee` (M102–M103):** `--boot-mmio` maps declared 4 KiB-aligned regions with `PCD | PWT | NX` (`0x8000_0000_0000_001b`, assuming standard x86 reset PAT `UC` and VMM-matching non-RAM MMIO addresses); `--boot-dma-shared` reserves guard-paged zero-init `RW | NX` RAM and enforces an exact non-refined `main` signature (`param.refinement.is_none()` prevents unverified boot arguments from eliding bounds checks). `core.virtq` (`pub linear struct Virtq[const Q]`) confines descriptors to the payload slice disjoint from ring tables and enforces private RAM bookkeeping + release/acquire `dma_fence()` ordering against hostile shared-ring contents (physical host-DMA isolation from guest private RAM still requires a platform IOMMU/hypervisor). `core.tee` returns strictly `Unverified*` evidence (`parse_tdx_quote_v4` is parse-only in `v2.8.0`); `std.tee` seals `VerifiedSevSnpIdentity` with zero `pub` fields, a private `Seal` enum, non-`#[repr(C)]`, and compiler-enforced `arena_alloc_slice` foreign-private-field/type-name rejection (`E0225`), verifying AMD SEV-SNP v2/v3 reports with P-384 `ecdsa_p384_verify_der` over `raw[0..672]` against a caller-pinned VCEK (callers remain responsible for VCEK-to-`chip_id`/`reported_tcb` binding and minimum TCB rollback policy).
