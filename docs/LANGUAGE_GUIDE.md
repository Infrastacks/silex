# Silex Language Guide

This guide tours Silex (`v2.4.0`) end to end. Every bare ```` ```sx ```` code block in this document is verified by `silexc check --no-cache` as part of the compiler test suite (`crates/silexc/tests/m51.rs`). Blocks tagged `sx,compile_fail` are verified to be rejected by the compiler.

---

## 1. Mutable Value Semantics (`let` / `inout` / `sink` / `copy`)

Silex replaces lifetime-annotated references with four explicit parameter passing modes:

- `let` — immutable, non-escaping scoped borrow (default read-only access).
- `inout` — exclusive, in-place mutable borrow (must be marked `inout` at call sites).
- `sink` — ownership transfer (required for `linear` values).
- `copy` — explicit independent copy of a copyable value.

```sx
module mvs_demo

struct Counter {
    value: u64,
}

fn read(let c: Counter) -> u64 {
    c.value
}

fn bump(inout c: Counter, copy delta: u64) {
    c.value = c.value + delta;
}

test "mvs modes" {
    var c = Counter { value: 10u64 };
    bump(inout c, 5u64);
    if read(c) != 15u64 {
        trap();
    }
}
```

Aliasing an `inout` parameter with another live borrow is rejected at compile time:

```sx,compile_fail
module alias_fail

fn swap_add(inout a: u64, inout b: u64) {
    a = a + b;
}

fn bad() {
    var x = 1u64;
    swap_add(inout x, inout x);
}
```

---

## 2. Linear Types

A `linear struct` must be consumed **exactly once** on every control-flow path (including early returns and `?`). This prevents forgotten cleanups, double closes, and nonce reuse at compile time.

```sx
module linear_demo

linear struct Nonce {
    id: u64,
}

fn consume_nonce(sink n: Nonce) -> u64 {
    let Nonce { id } = sink n;
    id
}

fn use_once(let id: u64) -> u64 {
    let n = Nonce { id: id };
    consume_nonce(sink n)
}
```

Forgetting to consume a linear binding fails with `E0301_LINEAR_NOT_CONSUMED`:

```sx,compile_fail
module linear_leak

linear struct Ticket {
    id: u64,
}

fn drop_ticket(let id: u64) {
    let t = Ticket { id: id };
}
```

---

## 3. Typed Memory Spaces (`@host`, `@enclave`, `@dma_shared`, `@gpu`)

Every value lives in a compile-time memory space:

| Space | Meaning | Typical Flow |
|---|---|---|
| `@host` | Default CPU RAM | Standard computation and public buffers |
| `@enclave` | Confidential private memory | Cannot flow to `@dma_shared`, `@host`, or external outputs without authorized transfer |
| `@dma_shared` | Shared host-device bounce memory | Accessed only via checked DMA intrinsics (`dma_read_*`, `dma_write_*`, `dma_atomic_*`) |
| `@gpu` | Device memory | Accessed inside `kernel` functions or transferred via `copy_to_gpu` / `copy_from_gpu` |

```sx
module spaces_demo

fn copy_secret(let src: Slice[u8]@enclave, inout dst: MutSlice[u8]@enclave) {
    if src.len == dst.len {
        for i in 0..src.len {
            dst[i] = src[i];
        }
    }
}
```

Passing `@enclave` data directly where `@host` is expected fails with `E0401_SPACE_MISMATCH` / `E0412_SPACE_LEAK`:

```sx,compile_fail
module space_leak

fn export_public(let buf: Slice[u8]@host) -> u8 {
    if buf.len > 0usize { buf[0] } else { 0u8 }
}

fn leak(let secret: Slice[u8]@enclave) -> u8 {
    export_public(secret)
}
```

---

## 4. Zero Ambient Authority: Capabilities & Attenuation

Functions cannot touch files, clocks, entropy, networks, crypto, GPUs, or unsafe operations without an explicit capability token (`cap Net`, `cap Fs`, `cap Clock`, `cap Rng`, `cap Crypto`, `cap Gpu`, `cap Unsafe`). Package manifests (`silex.toml`) bound what every package may request.

Tokens can be narrowed with `attenuate`, which consumes the parent and can never widen authority:

```sx,ignore
module cap_demo

fn narrow_net(sink parent: cap Net) {
    let sub: cap Net[AllowHost("a:443")] = attenuate(parent);
}
```

---

## 5. Generics, Traits, Associated Types & Declaration Bounds

Silex supports static generics (type and `const` parameters), traits with associated types, default generic methods, equality constraints (`T: Trait[Item = U]`), and **declaration-time associated-type bounds** (`type Item: Bound;`).

```sx
module traits_assoc_demo

trait Hashable {
    fn hash(let self) -> u64;
}

trait Container {
    type Item: Hashable;
    fn get(let self) -> Self::Item;
}

struct Value {}

impl Hashable for Value {
    fn hash(let self) -> u64 {
        42u64
    }
}

struct Wrapper {}

impl Container for Wrapper {
    type Item = Value;
    fn get(let self) -> Value {
        Value {}
    }
}

fn hash_it[H: Hashable](let v: H) -> u64 {
    v.hash()
}

fn digest[C: Container](let x: C::Item) -> u64 {
    hash_it[C::Item](x)
}

test "associated type bound" {
    if digest[Wrapper](Wrapper {}.get()) != 42u64 {
        trap();
    }
}
```

Key rules for `type Item: Bound;`:
- Bounds must name user-declared traits (there is no built-in `Copy` trait in `v1.0.0`).
- Each bound is proved once per `impl` at declaration time in the `impl`'s own parameter context; missing satisfaction fails with `E0228_TRAIT_CONTRACT_MISMATCH`.
- Associated-type equalities, projections, or const arguments inside a declaration bound fail closed with `E0233_UNSUPPORTED_ASSOC_PROJECTION`.
- `T: A[X = U]` rewrites `T::X` to `U` and does **not** implicitly synthesize `U: B`; declare `U: B` explicitly.
- Passing `T::X` to a generic parameter bounded by `B` is supported; direct method calls on `T::X` values are deferred to `v1.1+`.

---

## 6. Refinements & `@host` `forall` Range Contracts

Internal functions can attach `requires` and `ensures` clauses using decidable integer, length, and scalar field predicates. Entry values in `ensures` are written `old(self.field)`.

```sx
module contracts_demo

const HEADER: usize = 3usize;

fn next_frame(let buf: Slice[u8], let off: usize) -> usize
    requires off <= buf.len && HEADER <= buf.len - off
    ensures result <= buf.len
{
    let tag = buf[off];
    let size = ((buf[off + 1] as usize) * 256) | (buf[off + 2] as usize);
    let start = off + HEADER;
    if tag == 0u8 || size > buf.len - start {
        return 0usize;
    }
    let end = start + size;
    if end <= buf.len {
        return end;
    }
    0usize
}

export "C" fn parse_frame(let buf: Slice[u8], let off: usize) -> usize {
    if off <= buf.len && HEADER <= buf.len - off {
        return next_frame(buf, off);
    }
    0usize
}
```

For `@host` arrays, `Slice`, or `MutSlice`, loops and contracts may use universal range quantifiers of the form `(forall i in lo..hi: P)`:

```sx
module forall_demo

fn ascii_prefix(let buf: Slice[u8]) -> usize {
    var k: usize = 0usize;
    while k < buf.len
        invariant (k <= buf.len)
        invariant (forall i in 0..k: buf[i] <= 127)
    {
        if buf[k] > 127u8 {
            return k;
        }
        k = k + 1usize;
    }
    k
}
```

---

## 7. Loop Invariants & Termination `decreases`

`while` loops and concrete non-kernel functions can declare `decreases (<expr>)` with a pure unsigned host scalar measure of the form `x` or `hi - lo`. Failure to prove strict descent without wraparound reports `E0707_DECREASES_DESCENT`.

```sx
module descent_demo

fn sum_to(let n: u64) -> u64 {
    var i: u64 = 0u64;
    var acc: u64 = 0u64;
    while i < n invariant (i <= n) decreases (n - i) {
        acc = acc + i;
        i = i + 1u64;
    }
    acc
}

fn countdown(let n: u64) -> u64 decreases (n) {
    if n == 0u64 {
        return 0u64;
    }
    countdown(n - 1u64)
}
```

> **Scope note:** `decreases` on a function checks strict descent on direct self-calls only. Mutual recursion, recursion across generic instances, and calls to external C functions report `E0708_UNSUPPORTED_RECURSION_DESCENT`.

---

## 8. Embedded `core.*` Modules

`silexc` embeds capability-free standard modules directly into the compiler:

| Module | Contents |
|---|---|
| `core.bytes` | Little-endian and big-endian scalar read/write helpers |
| `core.codec` | Const-generic binary reader/writer adapters |
| `core.collections` | Arena-backed `SliceVec` and fixed-capacity containers |
| `core.dma_ring` | Separated 64-byte SPSC DMA ring (`DmaRing64Producer`, `DmaRing64Consumer`) |
| `core.dma_mpsc` | Multi-producer single-consumer 64-byte CPU ring (`x86_64` / `aarch64` coherent memory) |
| `core.hash` | `Hasher` trait and `Sha256` (NIST test vectors) |
| `core.ring` | `RingBuf[T, N]` bounded ring buffer |
| `core.sync` | Host SPSC synchronization helpers |

```sx
module core_demo

import core.hash { Sha256, sha256_new };

fn hash_empty() -> [u8; 32] {
    var h: Sha256 = sha256_new();
    Sha256::finish(inout h)
}
```

---

## 9. C FFI (`export "C"`)

Concrete functions marked `export "C"` use the stable C ABI. Silex generates matching `.h` headers and `.caps.json` manifests alongside `.o` and `lib*.a`. Preconditions (`requires`) are forbidden on `export "C"` boundaries (`E0704_CONTRACT_BOUNDARY_FORBIDDEN`); validate untrusted inputs explicitly inside the exported wrapper.

```sx
module ffi_demo

export "C" fn clamp_percent(let value: u32) -> u32 {
    if value > 100u32 {
        return 100u32;
    }
    value
}
```

---

## 10. WASI Handles (`WasiFd[Root("...")]`)

On `wasm32-wasip1`, opened file descriptors carry a compile-time root path parameter in `WasiFd[Root("/in")]`. Each read, write, and close must pass a matching `cap Fs` token with the same root. Handles are linear and must be closed exactly once on every path.

```sx,wasi
module wasi_root_demo

fn read_one(
    let fs: cap Fs[ReadOnly, Root("/in")],
    inout fd: WasiFd[Root("/in")],
    inout buf: MutSlice[u8]@host
) -> Result[usize, u32] {
    wasi_fd_read_handle(fs, inout fd, inout buf)
}
```

The root path exists only at compile time; at runtime the trusted WASI launcher must isolate each preopen directory and enforce symlink confinement. See [benchmarks/wasi_fs_relay/](../benchmarks/wasi_fs_relay/) for a complete dual-root relay.

---

## 11. Known Limitations (`v2.4.0`)

The following features are intentionally out of scope for `v2.4.0`:

- **TLS 1.2, 0-RTT, PSK resumption & client-side SPIFFE server-SVID verification:** `std.tls` implements RFC 8446 TLS 1.3 with X25519, AES-128-GCM/SHA-256, AES-256-GCM/SHA-384, ChaCha20-Poly1305/SHA-256, Ed25519 and constant-time RFC 6979 P-256 signing, mutual TLS (`tls_server_init_mtls`, `tls_server_init_mtls_strict`, `tls_client_init_mtls`), strict EKU enforcement (`X509EkuPolicy::RequireExplicit`), and server-side multi-CA-safe SPIFFE X.509-SVID peer extraction (`tls_peer_spiffe_id`, `tls_peer_leaf_sha256`); HelloRetryRequest, 0-RTT, PSK resumption, post-handshake auth, and TLS-client server-SVID verification remain out of scope.
- **Packed SIMD on SPIR-V:** Portable SIMD supports `v4f32`, `v8f32`, `v8f16`, `v8bf16`, `v16i8`, and `v4i32` (`simd_load`/`store_bf16x8`, `simd_bf16x8_to_f32x8`, `simd_f32x8_to_bf16x8`, `simd_load`/`store`/`add_i32x4`, `simd_dot_acc_i8x16`/`q4x16`, `simd_hadd_i32x4`) on CPU backends with strictly non-wrapping scaled-loop bounds/overflow elision; unsupported packed `v8bf16` and `v4i32` window/add operations on SPIR-V reject upfront with `E0604_UNSUPPORTED_TARGET`.
- **Open-world dynamic dispatch (vtables):** Silex provides bounded closed-world `dyn Trait[T1, T2, ...]` (`1..=64` concrete types, zero heap) rather than open-world heap vtables.
- **Existential quantifiers (`exists`):** Only single-view `@host` universal range contracts `(forall i in lo..hi: P)` are supported (no nested `forall`, no multi-array relational quantifiers, no non-`@host` quantifiers).
- **ISR channels & `@enclave` CAS:** Standalone `--emit=exe` binaries support `cap Thread` (`thread_spawn`/`thread_join` with scoped `ThreadHandle[R]`), cross-thread `SpscChannel` handoff, and `@enclave` `AtomicU32`/`AtomicU64` (`new`/`load`/`store`/`fetch_add`); ISR `SpscChannel` handoff and `@enclave atomic_cas` remain out of scope.
- **WASI preview2 / Component Model (`wit`):** WebAssembly support targets `wasm32-unknown-unknown` and `wasm32-wasip1` (`Clock`, `Rng`, `Fs` only; no WASI `cap Net`).
- **Mutual-recursion termination:** `decreases` on functions proves strict descent on direct self-calls only.
- **Self-hosting:** `silexc` is implemented in Rust (`#![forbid(unsafe_code)]`).

## Use the embedded standard library (M64)

Import the items you need. A reader borrows the input. A writer uses a mutable slice and records its position in `off`. Check the result before you use the output.

```sx
module example
import std.io {ByteReader};

fn read_size(let data: Slice[u8]) -> Option[u32] {
    var r = ByteReader {buf: data, off: 0usize};
    (inout r).read_be_u32()
}
```

Use `std.collections` for fixed storage. Give each byte arena a unique ID. Discard all its old marks and slices after a successful reset.

Use `json_validate` or `cbor_validate` to check a complete document. The writers emit individual tokens. Supply the object keys in canonical order and the correct container counts. JSON string lookup takes a decoded UTF-8 key and returns the number of bytes written.

For `std.http`, put each header in caller storage as `name:value` without CRLF. A `Header` gives the start, colon and exclusive end offsets. Supply a matching Content-Length for a nonempty body. Advance the input by `HttpMessage.consumed` after a successful parse.

For streaming HTTP, call `http_parse_request_head` or `http_parse_response_head`. Pass the request method for a response. Retry an incomplete head with all prior bytes. Close the connection on invalid input. Start the body at `header_end` and follow `BodyFraming`. Read exactly the specified length for `ContentLength`. For `CloseDelimited`, read to EOF and do not reuse the connection.

For `Chunked`, use `chunk_decoder_new` with a total byte limit. Call `chunk_decode_step` with each input slice and an output buffer. Advance by `consumed` and use only `written` output bytes. On `OutputFull`, supply more output space. Keep any input after `Done` for the next message.

For server-sent events, use `sse_parser_new` with a line limit. Set `data_len` to zero and keep the same data buffer across calls to `sse_parse_step`. Advance by `consumed`. Read the first `n` bytes on `Event(n)` before the next call. The parser joins data lines with LF and resets `data_len`. Discard an incomplete event at EOF.

For JSON, `json_cursor_new` validates the whole document with your byte and member limits. Keep the input unchanged. Use `json_peek_kind` to select a reader. Pair `json_enter_object` with `json_exit_object` and `json_enter_array` with `json_exit_array`. Call `json_next_field` or `json_next_elem` before each value. Compare quoted key ranges with `json_key_eq`. Read the value, decode a string into caller storage with `json_decode_string`, or call `json_skip_value`. After a writer overflow or invalid UTF-8, discard the output and start a new writer.
