---
name: silex
description: Write, inspect, and repair Silex v2.9.0 systems code. Use for .sx modules, ownership, memory spaces, capability policies, MmapRo, par_for_chunks, SIMD/GPU ABI v2 + SPIR-V-MLIR metadata, PVH MMIO/PIO/TEE intrinsics/virtq, core.tee/std.tee chain verifiers, std.tls/x509, virtual workspaces, target layouts, and compiler diagnostics.
---

# Silex (`v2.9.0`)

Read the project manifest and the relevant public docs: `docs/GETTING_STARTED.md`, `docs/LANGUAGE_GUIDE.md`, `docs/CLI_AND_DIAGNOSTICS.md`, `docs/SECURITY_ARCHITECTURE.md`, and `docs/SPEC.md`. Keep authority and storage explicit.

Run `silexc --version --no-cache` to check that you use `silexc 2.9.0` with this guide.

## Verification and device code

- Use `trait Container { type Item: Hashable; }` to attach user-declared trait bounds or the compiler-owned `Copy` marker trait (`E0235` forbids user declarations/impls of `Copy`). Bounds are proved once per `impl` (`E0228` on failure; `E0233` on equalities/projections/const args inside a declaration bound). Projection chains (`T::A::B`, up to 16 hops), direct trait method calls on `T::X`, and closed-world `dyn Trait[T1, ...]` (`1..=64` concrete types) are supported.
- **Portable quantized SIMD, `bf16` C-ABI & `--cpu-profile` (`v2.2`–`v2.7`):** Use `v4f32`, `v8f32`, `v8f16`, `v8bf16`, `v16i8`, `v4i32`, `simd_dot_acc_i8x16`/`q4x16`, `simd_load_bf16x8`, `simd_bf16x8_to_f32x8`, and `simd_f32x8_to_bf16x8` with non-wrapping `base + k * c + d` loop contracts (`n <= USIZE_MAX / c`) for zero-trap LLVM `-O3` inner loops. Select `--cpu-profile=x86-64-v3` (AVX2 `vpmaddwd`) or `--cpu-profile=armv8-dotprod` (Linux `sdot.4s`) on hosted `--release` builds (or `[build] cpu_profile` in `silex.toml`; non-baseline rejects `--dev`/`--freestanding`/`--boot-format=pvh` with `E0604`). Hosted executables embed a baseline startup CPU guard; `--emit=obj`/`lib` carry no guard and require a compatible host CPU. At C boundaries (`export "C"`/`extern "C"`), `Slice[bf16]`/`MutSlice[bf16]` (`Host`/`DmaShared`), `inout bf16` (`Host`), and `#[repr(C)]` `bf16`/`[bf16; N]` fields map to `uint16_t`; by-value `let`/`copy`/`-> bf16` and `@enclave` `bf16` C params reject with `E0601`.
- **Capability-gated read-only snapshot mapping (`MmapRo`, `v2.7`):** Open a confined `FileHandle[ReadOnly, Root(p)]` under `cap Fs[ReadOnly, @alias]`, call `fs_mmap_ro(sink h, max_bytes)` (`<= 4 GiB`), borrow an immutable `Slice[u8]@host` via `mmap_as_slice(m)` (tracked by MVS loans: `E0204`/`E0203`/`E0207` forbid closing `m` while any view is live), and consume `m` exactly once with `mmap_close(sink m)` (`E0301`/`E0302`).
- **Zero-copy scoped multi-core parallelism (`par_for_chunks`, `v2.7`):** Under `cap Thread`, call `par_for_chunks(t, num_threads, chunk_len, worker_fn, inout out_slice, extra_args...)` with a concrete `@host` worker `fn w(copy idx: usize, inout chunk: MutSlice[U], let shared: Slice[T], ...)` (zero contracts/`where` refinements, non-zero-sized `U`, `worker_data` types only, no `cap`/OS handles/`@enclave`/`@dma_shared`, disjoint `inout` vs shared slices, hard `E0606` stack budgets: `<= 1.5 MiB` worker, `<= 6 MiB` hosted `main`).
- **Anti-spec-gaming `W0701_VACUOUS_REQUIRES` (`v2.7`):** `silexc check --diag=json` and `silexc build --diag=json` warn (`W0701_VACUOUS_REQUIRES`) when a function's `requires` clauses are proved statically contradictory across all concrete instances. Fix contradictory preconditions rather than ignoring `W0701`.
- **GPU ABI v2, SPIR-V-MLIR metadata, `@gpu_shared`, barriers & races (`v2.2`–`v2.9`):** `silexc build --emit=ptx` emits line-anchored `// silex.abi.v2` signatures and `<stem>.gpu.json`; `--emit=spv` emits `<stem>.spv.mlir` and distinct `<stem>.spv.gpu.json` (`format: "spirv-mlir"`, `mlir_sha256`, `local_size_x`, `storage_stride_bytes: 8`; constant `block_x > 1024` rejected at emit). Host runtimes (`include/silex_gpu_rt.h` `SILEX_GPU_RT_ABI_VERSION 2u`, `SILEX_GPU_ATTEST_MAX_ENVELOPE_BYTES = 13364u`, `sim.c`, opt-in mock-verified `runtime/silex_gpu_rt_cuda.c`) validate exact kind/width/protection/non-aliasing and poison+quarantine on drain/wipe/context-fatal errors; opt-in `#ifdef SILEX_NVML_PATH` builds open `ctx == NULL` attest-only `REAL+CONFIDENTIAL` sessions (`silex_gpu_attest` emits `SXGA` v1; all 11 other ops return `ATTESTATION_REQUIRED`). Declare `@gpu_shared` SRAM within the configured budget (`E0238`), call `gpu_barrier()` only under workgroup-uniform control flow (`E0237`), and keep `@gpu`/`@gpu_shared` accesses statically disjoint (`E0219`). Unsupported packed `v8bf16`/`v4i32` ops on SPIR-V reject with `E0604`.
- **PVH uncached MMIO, boot DMA, `mmio_*`/`pio_*`/`tee_*` & `core.virtq` (`v2.8`–`v2.9`):** Freestanding `x86_64-unknown-none-elf` PVH/Multiboot2 builds support `--boot-mmio <base>:<size>` (`PCD|PWT|NX`, `<= 8` regions, `<= 512` pages, 4 KiB-aligned, no 2 MiB straddle) and `--boot-dma-shared=<size>` (guard-paged `RW|NX`; requires exact non-refined `fn main(sink root: RootCap, inout dma: MutSlice[u8]@dma_shared, copy dma_phys: u64)`). `mmio_{read,write}_{u8,u16,u32,u64}` and freestanding `x86_64` `pio_{in,out}_{u8,u16,u32}` require `cap Unsafe` and reject `@enclave` (`E0401`). Freestanding `x86_64-unknown-none-elf --release` adds `cap Unsafe`, `@host`-only `tee_vmgexit`, `tee_pvalidate` (bit 31 = `CF`), and allowlisted `tee_tdcall` (`{1, 3, 4, 6}`, `out.len >= 6`, `E0604` on all other targets). `dma_read_pod`/`dma_write_pod` require `pub` struct names, fields, and phantom type arguments across module boundaries (`E0308_PRIVATE_FIELD`). Use linear `core.virtq::Virtq[const Q]` (`Q` power-of-two `1..=256`, `dma_phys` bound at `virtq_init`) for hostile-ring-safe VirtIO v1.2 split virtqueues.
- **Pure-Silex `core.tee` & sealed `std.tee` (`v2.8`–`v2.9`):** `core.tee` parses `UnverifiedSevSnpReport` (v2/v3), `UnverifiedTdxTdReport`, `UnverifiedTdxQuote` v4, and `UnverifiedGpuEvidence` (`parse_gpu_evidence_v1`) with zero heap/capabilities. `std.tee` returns sealed `VerifiedSevSnpIdentity` (`verify_sev_snp_report_with_vcek` or full ARK→ASK→VCEK + optional ASK CRL `verify_sev_snp_report_with_chain`) and sealed `VerifiedTdxIdentity` (`verify_tdx_quote_v4` against caller-pinned Intel Root CA, optional 21-octet PCK CRL, QE policy, exact `TEE_TCB_SVN[1]` equality, and P-256 verification).
- **Pure-Silex `std.tls` & `std.crypto.x509`:** Use `tls_server_init_mtls_strict`, `tls_peer_spiffe_id`, `tls_peer_anchor_index`, immediate fail-closed `tls_close`, `x509_verify_crl_issuer` (startup v3 CA + CRL validation requiring `BasicConstraints.cA` + `keyCertSign` & `cRLSign`), `x509_verify_crl_with_meta`, and `x509_crl_number_cmp` (always check `has_crl_number` first; absent is never zero; independently pin/validate `issuer_der`).
- **Virtual `[workspace]` & `silexc fmt`:** Use `[workspace] members = [...]` with sibling `[dependencies.<name>] workspace = true`, `-p <name>` for `build`/`inspect`/`verify`/`sarif`, and `silexc fmt --check <nested>/silex.toml` for clean non-member/non-vendor staged workspaces.
- **Freestanding micro-VMs & sandboxed anti-dump:** Use `--freestanding --release --emit=exe --target=x86_64-unknown-none-elf --boot-format=pvh|multiboot2` (`E0609`). Programs with `cap Sandbox` enforce `RLIMIT_CORE=0` (Linux + macOS) and `PR_SET_DUMPABLE=0` (Linux) before confinement.
- Use `T: Trait[Item = U]` when a generic function needs `T::Item` to equal `U`. Check the implementation for a mismatch on E0234. `T: A[X = U]` does not implicitly synthesize `U: B`; declare `U: B` explicitly.
- Use `(forall i in lo..hi: P)` in a contract or a while loop invariant. Prove both bounds on one `@host` view. For a checked prefix, use `invariant (forall i in 0..k: buf[i] <= 127)`.
- Keep the exact root on each linear `WasiFd[Root("/in")]`. Use the matching capability for reads, writes and close. See `benchmarks/wasi_fs_relay/` for separate input and output preopens.
- Use `while i < n invariant (i <= n) decreases (n - i)`. Prove strict unsigned host descent on every back edge, including `continue`, for E0707. Check index safety separately.
- Use `fn f(let n: u64) decreases (n)` to prove strict descent on direct self-calls. Check `recursion_descent_proven` in inspection output. This does not prove total termination.
- Use `dma_atomic_fetch_add_u32`, `dma_atomic_fetch_add_u64`, `dma_atomic_cas_u32` and `dma_atomic_cas_u64` only on coherent, cacheable, shareable CPU memory. Prevent concurrent device writes to the same word. Use u32 on RV32 and Thumb. Align the separated SPSC ring in `core.dma_ring` to 64 bytes.
- Use associated types such as `Self::Item` and generic trait methods with optional default bodies. Match each parameter kind, bound, mode, space and contract in the impl. Call `x.id[u32](v)` through a trait bound. Use a concrete receiver for const arguments.
- For native release line tables, run `silexc build app.sx --release -g --emit=obj,llvm-ir`. Map `/silex` to the source tree. Use `--debug-info` as an alias.

- Put `invariant (...)` after a `while` condition or a `for` range. For `E0705`, prove the entry state. For `E0706`, restore the invariant on each back edge, including `continue`.
- Use `(inout r).read_exact[4]()` with `core.codec` and `RingBuf[u8, 8]` from `core.ring`. For `E0805`, reduce the number or depth of generic specializations.
- Use `core.dma_mpsc` only for coherent, cacheable, shareable CPU memory on x86_64 or aarch64. Align the buffer to 64 bytes. Give each buffer a unique ring ID and one consumer. Use a separate producer handle per core. A stalled producer can block the head. Retry `Ok(None)` even if later slots are ready. See `benchmarks/systems/dma_mpsc64.sx`.
- Use `core.dma_ring` on coherent or uncached DMA memory. Initialize both endpoints while idle. Keep the same window. Validate each private descriptor copy. Volatile POD transfers can tear.
- For local native builds, use `silexc build file.sx --release --out out --cache-dir cache --stats`. Only Clang object compilation can be reused (with a tool-hash sidecar requiring files >= 1 MiB, `ctime` >= 2 s old, and mode `0600`). Build ignores `SILEX_CACHE_DIR`. Use `--no-cache` and `SILEX_CACHE_DIR=""` for CI, release, signing, and oracle evidence. SHA-256 detects corruption only; same-account processes are inside the local trust boundary.
- For local work, run `silexc check file.sx --cache-dir "$HOME/.cache/silex" --stats`. Keep the cache outside the Git checkout. The status goes to stderr. Under `--locked`, supply the path explicitly because the compiler ignores `SILEX_CACHE_DIR`. Use `--no-cache` for CI, release and audit checks. Same-user processes can forge entries. Build, test and inspect always verify from source.

## Values and storage

- Use `let` for shared read access. Use `inout` for exclusive modification. Mark the argument `inout` at the call site. Do not pass overlapping storage to an exclusive parameter.
- Use `copy` for an independent copy of a copyable value. Use `sink` to transfer ownership. Consume a `linear` value exactly once on each path, including early returns and `?`.
- Use `Arena[N]@space` for bounded storage in the selected memory space. For example, initialize `var a: Arena[256] = Arena::new();`. Match both results of `arena_alloc_slice[u8](inout a, 32)`. Handle overflow and exhaustion.
- An `@scoped` struct can hold a borrowed view. Keep it local and within the lifetime of the backing storage. Do not return it or reuse the arena while its mutable view is live. The `core.collections.SliceVec[T]` type uses a caller-supplied `buf` and a logical `len`. Start with length zero and check the result of each push.

## Methods and channels

Define inherent methods in the module of the struct or enum. Use `pub` for external access. Put the mode before `self` and omit the type. Use `c.read()` for `let` or `copy`, `(inout c).advance(buf)` for mutation and `(sink c).finish()` for transfer. Use `ensures` on receiver methods. Check `old(self.off)` against the exit value on every path, including `?`.

Keep split SPSC endpoints in one host frame. Use volatile DMA atomic loads and stores for aligned device status. Treat the result as untrusted.

## Authority and data flow

Pass the smallest required token through each call. There is no ambient authority. Use `cap Alloc`, `cap Crypto`, `cap Net`, `cap Fs`, `cap Clock`, `cap Rng`, `cap Gpu`, or `cap Unsafe` only where required. Check the root grant and each dependency grant. To narrow an owned token, give the result an explicit type.

```sx
let sub: cap Net[AllowHost("a:443")] = attenuate(parent);
```

Attenuation consumes the parent and cannot widen its policy. Do not add a grant to silence a diagnostic.

Keep public CPU data in `@host`. Keep secrets and secret-dependent control flow in `@enclave`. Use only authorized declassification. Treat `@dma_shared` as untrusted device storage. Use the DMA operations to copy and validate data. Use the GPU buffer and launch protocol for `@gpu`. The compiler checks space boundaries at compile time.

## Contracts and build targets

- Put `requires i < buf.len` on an internal helper. Prove it at each call. Use `ensures result <= buf.len` for an offset that may reach the end. Check inputs inside an `export "C"` wrapper. It cannot declare `requires`.
- Native object and archive verification is unconditional. For `E0607`, check the target, symbol list and sections before linking.
- Keep `wasm32-unknown-unknown` free of imports. On `wasm32-wasip1`, grant only the capabilities used. Pass `cap Clock` to `wasi_clock_time_get` and `cap Rng` with an `inout MutSlice[u8]@host` to `wasi_random_get`. Handle errors before using the bytes. See `benchmarks/wasi`.

- For WASI files, match the exact guest name such as `Root("/sandbox")` in the manifest, parameters and launcher preopen. Use up to 256 graphic ASCII bytes and no backslash, empty, dot or parent segments. A failed preopen check gives `Err(76)`. Only `Root("/")` skips this check. The launcher controls host access. The root is checked at compile time. Handles carry no runtime tag.
- Raw `wasi_fd_read` and `wasi_fd_write` accept stdio `0..=2` only. Expect `Err(8)` for `fd >= 3`. Open relative paths under the WASI host preopen with `wasi_path_open_ro` or `wasi_path_open_create`. Pass the linear `WasiFd` by `inout` to `wasi_fd_read_handle` or `wasi_fd_write_handle`. Consume it once with `wasi_fd_close(fs, sink fd)` even on error paths.
- Use `wasi_fd_read` with Fs ReadOnly or ReadWrite at root `/`. Use ReadWrite for `wasi_fd_write`. Handle short transfers, EOF, zero writes and `Err(61)` for invalid counts. The host must preserve guest memory. See `benchmarks/wasi_fs`.

## Inspect and repair

1. Run `silexc inspect --json --locked .` for a locked package. For a standalone file use `silexc inspect --json example.sx`. Inspect writes no files. A null layout indicates a template. A null stack total means the bound is unknown.
2. Select the same target in inspection, checking, and building. Use `--target wasm32-unknown-unknown` or `--target riscv32imac-unknown-none-elf` as needed. Use `--release --freestanding` for bare-metal builds. Check the stack limit with `--max-stack-bytes N`.
3. Run `silexc check --locked --diag=json .`. Read the code, span, labels, obligation, and suggested fix. Run `silexc --explain E0412` for that code or substitute the reported E0xxx code. Repair the cause and repeat the same check.
4. Run `silexc test --locked .` and use `silexc check --locked --diag=sarif .` for CI. Check the exit status. If verification fails, inspect the manifest and vendor changes before any intentional lock update.
