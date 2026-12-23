---
name: silex
description: Write, inspect, and repair Silex v1.0.0 systems code. Use for .sx modules, ownership, memory spaces, capability policies, target layouts, and compiler diagnostics.
---

# Silex (`v1.0.0`)

Read the project manifest and the relevant public docs: `docs/GETTING_STARTED.md`, `docs/LANGUAGE_GUIDE.md`, `docs/CLI_AND_DIAGNOSTICS.md`, `docs/SECURITY_ARCHITECTURE.md`, and `docs/SPEC.md`. Keep authority and storage explicit.

Run `silexc --version` to check that you use `silexc 1.0.0` with this guide.

## Verification and device code

- Use `trait Container { type Item: Hashable; }` to attach single-level user-declared trait bounds to associated types. Bounds are proved once per `impl` in the trait's defining module (`E0228` on failure; `E0233` on equalities, projections, or const args inside a declaration bound). Pass `T::X` to a generic parameter bounded by `B`; direct method calls on `T::X` and built-in `Copy` bounds are deferred to `v1.1+`.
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
