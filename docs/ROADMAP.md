# Silex Roadmap (`v2.0.0` & `v2.1.0`)

Silex `v1.0.0` delivered the core language, proof engine, dual compiler backends (Cranelift + LLVM/MLIR), zero-unsafe compiler workspace (`#![forbid(unsafe_code)]`), binary verification (`native_verify` / `wasm_verify`), and embedded high-assurance core workflow.

This roadmap charts two clear releases:

- **`v1.1.0` (Phase 13, M56–M59):** Backward-compatible compiler ergonomics, precision, debugging, and distribution driven directly by real-world dogfooding (`silex-verify`).
- **`v2.0.0` (Phases 14–16, M60–M67):** Capability-gated native OS I/O, process/sandbox isolation, structured concurrency, and a zero-ambient-authority standard library — enabling full standalone agent-authored security runtimes in pure Silex.

---

## Release 1: `v1.1.0` — Embedded Scale, Ergonomics & Tooling (Phase 13)

### M56 — Empirical Compiler & Ergonomic Fixes (`silex-verify` Friction Log)
1. **Package-name artifact emission:** Derive emitted `.a`, `.h`, and `.caps.json` basenames from `[package] name` in `silex.toml` when present, rather than the parent directory name.
2. **Liveness-aware stack-slot coalescing (`E0606`):** Coalesce non-overlapping local/temporary stack slots in the static stack budget estimator so multi-stage binary parsers stay within the default `4,096 B` 32-bit WASM/MCU budget.
3. **Inline mutable slice views (`inout arr[..]`):** Support scoped `inout arr[..]` sugar and add a targeted fix-it hint to `E0201_SECOND_CLASS_FORBIDDEN` (`use 'let', not 'var', for MutSlice views`).
4. **Two-phase scalar `copy` evaluation alongside `inout`:** Allow reading a `copy` scalar field of a struct in the same call that borrows that struct `inout` (e.g. `read_tlv(der, c.end, limit, inout c)`), evaluating the scalar copy before taking the mutable borrow.
5. **Scalar `copy` on `export "C"` parameters:** Accept `copy` mode on scalar C ABI parameters (equivalent to `let` at the C ABI).
6. **Actionable `--diag=json` hints for linear consumption:** Include concrete destructuring guidance (`let Name { .. } = sink value;`) on `E0301_LINEAR_NOT_CONSUMED` and `E0112_INVALID_CALL_ARG_MODE`.

### M57 — Large-Codebase Type-System Ergonomics
- Chained associated-type projections (`T::A::B`) and direct method calls on `T::X`.
- Built-in `Copy` trait bound and bounded `dyn Trait` / ergonomic static enum-dispatch with zero hidden heap allocations.

### M58 — Debugging, Distribution & Companion Showcase
- Full DWARF local variable and type descriptions (`!DILocalVariable` / `llvm.dbg.value`) + Cranelift DWARF emission.
- Signed prebuilt `silexc` release binaries for Tier 1 native hosts (`aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`).
- Companion `silex-verify` repository with hosted CI verifying native Rust/Python and zero-import `wasm32-unknown-unknown` parity.

### M59 — `v1.1.0` General Availability
- Cross-family soundness audit (`0 Critical / 0 High`), 8/8 hosted CI targets green, Ed25519-signed `v1.1.0` tag and release evidence.

---

## Release 2: `v2.0.0` — Standalone Agent-Authored Systems Runtime (Phases 14–16)

### Phase 14 — Capability-Gated Native Host I/O
- **M60 — Native `cap Fs[Mode, Root]` Runtime:** Port `WasiFd[Root("...")]` confinement to native Linux (`openat2` with `RESOLVE_BENEATH` / `O_NOFOLLOW`) and macOS (`O_NOFOLLOW` + per-component `fstat` confinement) with linear `FileHandle` (exact-once close).
- **M61 — Native `cap Net[AllowHost]` Runtime:** Wire `NetAllowHost(host)` and `NetListen(addr)` to native POSIX sockets and `epoll`/`kqueue` event loops. Full RFC 8446 TLS 1.3 (`std.tls`) is planned for `v2.1.0` as a separate pure-Silex layer over `TcpStream`, outside `silex_rt_net.c`.

### Phase 15 — Process Isolation & Structured Concurrency
- **M62 — [Native processes and startup confinement](SPEC.md#native-processes-and-startup-confinement)** provides pinned `Proc[Exec(...)]` grants, linear process and pipe handles, and root-only `Sandbox` startup. Linux uses Landlock and seccomp-bpf. macOS uses Seatbelt. Verify the Clang-built runtimes on Linux 6.2 or later before tagging v2.0.0.
- **M63 — [Structured threads and enclave atomics](SPEC.md#structured-threads-and-enclave-atomics)** adds the `Thread` grant, scoped `ThreadHandle[R]`, cross-thread SPSC endpoints and enclave load, store and fetch-add. Verify both backends and the Clang-built M62 and M63 runtimes on Linux 6.2 or later before tagging v2.0.0.

### Phase 16 — Standard Library, Verification & Flagship Standalone Runtime
- **M64 — Zero-Ambient-Authority Standard Library:** Implemented fixed collections, byte cursors, JSON, deterministic CBOR and HTTP/1.1 in five embedded `std.*` modules. All use caller storage and the core package policy.
- **M65 — [Offline executable verification](CLI_AND_DIAGNOSTICS.md#offline-executable-verification)** adds immutable package policies, optional SHA-256 pinning, sandboxed FIFO channels, timed reads and waits, wrapping multiplication and compile-time thread transfer limits.
- **M66 — [Flagship Standalone Proof](../examples/silex-shell/README.md) (complete).** The Silex proxy authenticates loopback requests, runs a confined file worker and signs deterministic CBOR receipts with Ed25519. The integration test verifies both binaries, kernel confinement and receipt signatures.
- **M67 — `v2.0.0` General Availability:** Version bump to `2.0.0`, cross-family release audit, Linux `x86_64` (kernel ≥ 6.2) + macOS `aarch64` dual-backend release gates (`needs: [test, build]`), signed `v2.0.0` release, and public documentation launch.

---

## Upcoming: `v2.1.0`
- **`std.tls` (RFC 8446 TLS 1.3):** Pure-Silex constant-time TLS 1.3 over `TcpStream` (outside `silex_rt_net.c`), reusing the verified pure-Silex cryptographic primitives.
