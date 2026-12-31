# Silex Language Guide

This guide tours Silex (`v2.22.0`) end to end. Every bare ```` ```sx ```` code block in this document is verified by `silexc check --no-cache` as part of the compiler test suite (`crates/silexc/tests/m51.rs`). Blocks tagged `sx,compile_fail` are verified to be rejected by the compiler.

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
- Bounds may name user-declared traits or the compiler-owned `Copy` marker trait (user declarations/implementations of `Copy` are rejected with `E0235_BUILTIN_TRAIT_FORBIDDEN`).
- Each bound is proved once per `impl` at declaration time in the `impl`'s own parameter context; missing satisfaction fails with `E0228_TRAIT_CONTRACT_MISMATCH`.
- Associated-type equalities, projections, or const arguments inside a declaration bound fail closed with `E0233_UNSUPPORTED_ASSOC_PROJECTION`.
- `T: A[X = U]` rewrites `T::X` to `U` and does **not** implicitly synthesize `U: B`; declare `U: B` explicitly.
- Passing `T::X` to a generic parameter bounded by `B`, chaining projections (`T::A::B`, up to 16 hops), and calling trait methods directly on `T::X` are all supported (M57).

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

## 11. Flagship `v2.1`–`v2.6` Capabilities Tour

### 11.1 Portable Quantized SIMD & `bf16` Storage C-ABI (`v2.2`–`v2.6`)

Silex provides fixed-width SIMD (`v4f32`, `v8f32`, `v8f16`, `v8bf16`, `v16i8`, `v4i32`) with bounds-check elision on verified `base + k * c + d` windows and portable `uint16_t*` C-ABI slices for `bf16` (`Slice[bf16]` / `MutSlice[bf16]` / `inout bf16`; by-value `let`/`copy`/`-> bf16` and `@enclave` `bf16` C boundaries reject with `E0601`):

```sx
module simd_bf16_tour

fn dot_bf16(
    let a: Slice[bf16],
    let b: Slice[bf16],
    let blocks: usize
) -> f32 requires blocks <= 64usize && blocks * 8 <= a.len && blocks * 8 <= b.len {
    var acc = simd_splat_f32x8(i32_to_f32(0i32));
    for k in 0..blocks {
        let x = simd_bf16x8_to_f32x8(simd_load_bf16x8(a, k * 8));
        let y = simd_bf16x8_to_f32x8(simd_load_bf16x8(b, k * 8));
        acc = simd_add_f32x8(acc, simd_mul_f32x8(x, y));
    }
    simd_hadd_f32x8(acc)
}

export "C" fn bf16_dot_entry(
    let a: Slice[bf16],
    let b: Slice[bf16],
    inout out: MutSlice[bf16],
    let blocks: usize
) {
    if blocks > 64usize || out.len == 0usize {
        trap();
    }
    let width = blocks * 8usize;
    if width > a.len || width > b.len {
        trap();
    }
    out[0] = f32_to_bf16(dot_bf16(a, b, blocks));
}
```

### 11.2 Pure-Silex `std.crypto.x509` Authenticated CRL Metadata & `std.tls` (`v2.1`–`v2.6`)

Pure-Silex sans-I/O `std.tls` and `std.crypto.x509` require no C crypto dependencies. Use `x509_verify_crl_issuer` at startup/reload against an independently pinned v3 CA (`BasicConstraints.cA = true` + `KeyUsage` `keyCertSign` & `cRLSign`), `x509_verify_crl_with_meta` at connection time, and `x509_crl_number_cmp` (after verifying `has_crl_number`) for atomic per-issuer rollback protection:

```sx
module crl_meta_tour

import std.crypto.x509 {X509CrlMetadata, X509Error, x509_crl_number_cmp, x509_verify_crl_issuer};

fn check_crl_freshness(
    let issuer_der: Slice[u8],
    let crl_der: Slice[u8],
    copy now_utc_secs: u64,
    let prev: X509CrlMetadata
) -> Result[X509CrlMetadata, X509Error] {
    let meta = x509_verify_crl_issuer(issuer_der, crl_der, now_utc_secs)?;
    if prev.has_crl_number {
        if !meta.has_crl_number || x509_crl_number_cmp(meta.crl_number, prev.crl_number) <= 0i32 {
            return Result::Err(X509Error::Usage);
        }
    }
    Result::Ok(meta)
}
```

### 11.3 Workgroup `@gpu_shared` Tiling, Uniform Barriers & Race Checking (`v2.2`)

GPU kernels can declare workgroup-local `@gpu_shared` SRAM (`E0238` budget, automatic entry/exit zeroing) and synchronize with uniform `gpu_barrier()` (`E0237` divergence check, `E0219` static race check):

```sx
module gpu_shared_tour

kernel fn scale_tile(
    let input: Slice[f32]@gpu,
    inout output: MutSlice[f32]@gpu
) {
    let tid = gpu_thread_id_x();
    let gid = gpu_block_id_x() * gpu_block_dim_x() + tid;
    var tile: [f32; 64]@gpu_shared;
    if tid < 64usize && gid < input.len {
        tile[tid] = input[gid];
    }
    gpu_barrier();
    if tid < 64usize && gid < output.len {
        output[gid] = tile[tid];
    }
}
```

### 11.4 Freestanding Micro-VM Images, Virtual Workspaces & `--cpu-profile` (`v2.2`–`v2.22`)

- **Freestanding PVH / Multiboot2 images:** Compile bare-metal x86-64 kernels with `silexc build examples/freestanding_vm/main.sx --freestanding --release --emit=exe --target=x86_64-unknown-none-elf --boot-format=pvh --no-cache` (pure-Rust ELF64 builder, 4 KiB hardware `W^X` paging, unmapped 4 KiB stack guard page, `12,288 B` bootable image).
- **Virtual `[workspace]` manifests (`E0513`):** Declare `[workspace] members = [...]` with sibling `[dependencies.<name>] workspace = true` in flat closures, select a member with `-p <name>`, and format explicit `.sx` files or clean explicit nested virtual manifests (`silexc fmt --check <stage>/silex.toml`) with full confinement.
- **Target ISA profiles (`--cpu-profile`):** Select `--cpu-profile=x86-64-v3` (AVX2 `vpmaddwd`) or `--cpu-profile=armv8-dotprod` (Linux `sdot.4s`) on hosted `--release` builds (or `[build] cpu_profile = "..."` in `silex.toml`). Hosted executables embed a strictly baseline startup CPU guard before `__silex_sandbox_init`; `--emit=obj` and `--emit=lib` carry no guard and require a compatible host CPU.
- **AVX-VNNI-INT8 (`v2.12`):** Select `--cpu-profile=x86-64-vnni-int8` with `--release --target=x86_64-unknown-linux-gnu` to lower signed 8-bit and Q4 dot products to `vpdpbssd`. The source does not change. Use Clang 16 or later (`E0603`). Other targets give `E0604`. The program exits with code 126 at startup if the CPU or the operating system lacks the required support.
- **AVX-512 VNNI (`v2.13`):** Select `--cpu-profile=x86-64-avx512-vnni` with the same target to lower those dot products to `vpdpbusd`. Use Clang 18 or later (`E0603`). The startup guard also requires AVX512F/DQ/BW/VL, AVX512_VNNI and operating system support for the ZMM state.
- **IGVM shared windows (`v2.14`)** support `--boot-mmio` and `--boot-dma-shared`. The guest converts host-backed DMA memory with SEV-SNP PSC or TDX MapGPA before `silex_main`. Validate all shared data. The dedicated `#VC` and `#VE` handlers terminate the guest.
- **IGVM vCPUs (`v2.15`):** Add `--boot-vcpus=<1..64>` to an IGVM build. The `=` is required. Only the first vCPU runs `main`.
- **Work on every vCPU (`v2.16`):** Call `tee_smp_run` from `main` to run one worker on all vCPUs. The other vCPUs park if the program does not use it. See the example below.
- **Attestation requests (`v2.17`):** Call `tee_tdx_get_report` in a TDX guest, or `tee_snp_guest_request` with a `std.tee::SnpGuestChannel` in an SEV-SNP guest. See the examples below.
- **Keys, certificates and quotes (`v2.18`):** Take the SEV-SNP message key with `tee_snp_take_vmpck`, get certificates with `tee_snp_extended_guest_request`, and request a TDX quote with `tee_tdx_get_quote`. See the examples below.
- **Derived sealing keys (`v2.19`):** In an SEV-SNP guest, get a key that is bound to the launch measurement with `snp_channel_seal_key_request` and `snp_channel_open_key_response`. Derive a data key with `std.crypto.hkdf`, and encrypt with `aes256_gcm_seal_enclave`. See the [specification](SPEC.md) for the fields and the [security architecture](SECURITY_ARCHITECTURE.md) for the limits.
- **Reports with the host's certificates (`v2.20`):** Pass the opened report and a private copy of the certificate table to `verify_sev_snp_report_with_cert_table`, or to `verify_sev_snp_report_with_vlek_cert_table` for a VLEK. See section 11.7.

#### Read a private file on a hosted target

Grant `Fs[ReadOnly, Root("/keys")]` in the manifest. Open an owner-only regular file with `FS_OPEN_READ`. The caller must close the handle. A successful read clears the unused tail. An error clears the full slice. Authenticate the data before use.

```sx,strict-read
module keys
fn load(inout h: FileHandle[ReadOnly, Root("/keys")],
        inout dst: MutSlice[u8]@enclave) -> Result[usize, i32] {
    fs_read_enclave_strict(inout h, inout dst)
}
```

#### Request trapping MMIO from a TDX guest

Grant `Unsafe` and build with `--release --freestanding --target x86_64-unknown-none-elf`. Map `--boot-mmio=0xfeb00000:4096` for this example. The caller must check the region against the boot configuration. Supply at least two output words. Check both the return value and `out[0]` before using `out[1]`.

```sx,tdx-mmio
module device
fn read_status(inout out: MutSlice[u64]@host, let u: cap Unsafe) -> u64 {
    let r = mmio_region(0xfeb00000u64, 4096u64, ReadOnly, u32);
    tee_tdx_mmio_read_u32(r, 0usize, inout out)
}
fn write_command(copy value: u32, inout out: MutSlice[u64]@host, let u: cap Unsafe) -> u64 {
    let r = mmio_region(0xfeb00000u64, 4096u64, WriteOnly, u32);
    tee_tdx_mmio_write_u32(r, 4usize, value, inout out)
}
```

#### Request trapping MMIO from an SEV-SNP guest

Use the same grant, target, region and output rules. Build an image with `--emit=exe --boot-format=igvm --boot-tee=sev-snp --boot-mmio=0xfeb00000:4096`. An image without an MMIO window fails to link. Each vCPU has its own GHCB page, so `main` and `tee_smp_run` workers can call these intrinsics. Do not call them from interrupt or exception handlers. If the return value is 0 and `out[0]` is nonzero, `out[1]` contains error detail, not device data.

```sx,snp-mmio
module device
fn read_status(inout out: MutSlice[u64]@host, let u: cap Unsafe) -> u64 {
    let r = mmio_region(0xfeb00000u64, 4096u64, ReadOnly, u32);
    tee_snp_mmio_read_u32(r, 0usize, inout out)
}
fn write_command(copy value: u32, inout out: MutSlice[u64]@host, let u: cap Unsafe) -> u64 {
    let r = mmio_region(0xfeb00000u64, 4096u64, WriteOnly, u32);
    tee_snp_mmio_write_u32(r, 4usize, value, inout out)
}
```

#### Run a worker on every vCPU

Use `tee_smp_run` in an SEV-SNP or TDX guest. Grant `Unsafe` and build with `--release --freestanding --target x86_64-unknown-none-elf --emit=exe --boot-format=igvm --boot-tee=sev-snp --boot-vcpus=4`. The worker runs once on each vCPU. Each one gets a separate part of `out`, and a part can be empty. The call returns after all workers finish. A worker can use at most 12,288 bytes of stack. It cannot dispatch again or use DMA, atomics or port I/O. If the host stops a vCPU, the call does not return.

```sx,snp-mmio
module parallel
fn invert(let u: cap Unsafe, copy id: u32, copy n: u32,
          let input: Slice[u8]@host, inout chunk: MutSlice[u8]@host) {
    for i in 0..chunk.len() {
        let old = chunk[i];
        chunk[i] = old ^ input[0];
    }
}
fn invert_all(inout out: MutSlice[u8]@host, let u: cap Unsafe) {
    let mask = [255u8; 1];
    tee_smp_run(u, mask[..], inout out, invert);
}
```

#### Request a local TDX report

Grant `Unsafe` and build with `--release --freestanding --target x86_64-unknown-none-elf --emit=exe --boot-format=igvm --boot-tee=tdx`. Pass a 64-byte nonce and a 1,024-byte output. The example retries only while the TDX module is busy. Use `out` only if the function returns `true`. The report is local evidence. A remote party needs a quote, which `tee_tdx_get_quote` requests.

```sx,tdx-mmio
module report
fn local_report(let nonce: Slice[u8]@host, inout out: MutSlice[u8]@host, let u: cap Unsafe) -> bool {
    var status = 0u64;
    for attempt in 0..1000 {
        status = tee_tdx_get_report(nonce, inout out);
        if (status >> 32u64) != 0x80000200u64 {
            return status == 0u64;
        }
    }
    false
}
```

#### Request an SEV-SNP attestation report

Grant `Unsafe` and `Declassify`. Build an image with `--emit=exe --boot-format=igvm --boot-tee=sev-snp --boot-dma-shared=8192 --max-stack-bytes=32768`. The last option also sets the size of the guest stack. The default of 16,384 bytes is too small for this complete exchange. Create the channel with `snp_channel()`, give it a fresh 32-byte VMPCK with `snp_channel_init`, and end it with `snp_channel_drop`.

Take the VMPCK from the secrets page once, on the boot vCPU, before other work starts. Call `snp_channel_init` only if `tee_snp_take_vmpck` returned `true`. You must hand each key to one channel only, and make sure that nothing else has used it. A second use of the same key breaks the encryption.

```sx,snp-request
module startup
import std.tee {SnpGuestChannel, snp_channel_init}

fn open_channel(inout ch: SnpGuestChannel@enclave, let u: cap Unsafe, let d: cap Declassify) -> bool {
    var key: [u8; 32]@enclave = [0u8; 32];
    if !tee_snp_take_vmpck(0u8, inout key[..]) {
        secure_zero(inout key[..]);
        return false;
    }
    snp_channel_init(inout ch, inout key[..], 0u8, 1u32, d)
}
```

```sx,snp-request
module guest
import std.tee {SnpGuestChannel, snp_channel_open_report_response, snp_channel_retire, snp_channel_seal_report_request}

fn exchange(inout page: MutSlice[u8]@host, inout dma: MutSlice[u8]@dma_shared, let u: cap Unsafe) -> bool {
    var pages = [0u8; 8192];
    for i in 0..4096 {
        pages[i] = page[i];
    }
    copy_to_dma(pages[..], inout dma);
    var words = [0u64; 2];
    for attempt in 0..1000 {
        if tee_snp_guest_request(inout dma, 0usize, 4096usize, inout words[..]) != 0u64 {
            return false;
        }
        if words[0] != 0u64 || words[1] != 0x200000000u64 {
            break;
        }
    }
    copy_from_dma(dma, inout pages[..]);
    for i in 0..4096 {
        page[i] = pages[4096 + i];
    }
    words[0] == 0u64 && words[1] == 0u64
}

fn request_report(inout ch: SnpGuestChannel@enclave, inout dma: MutSlice[u8]@dma_shared,
                  let nonce: Slice[u8]@host, inout report: MutSlice[u8]@host,
                  let u: cap Unsafe, let d: cap Declassify) -> bool {
    var page = [0u8; 4096];
    if dma.len != 8192usize || !snp_channel_seal_report_request(inout ch, nonce, 0u32, inout page[..], d) {
        return false;
    }
    if !exchange(inout page[..], inout dma, u) {
        snp_channel_retire(inout ch);
        return false;
    }
    snp_channel_open_report_response(inout ch, page[..], inout report, d)
}
```

On `BUSY` (`words[1] == 0x200000000`), the loop sends the identical request again. Every other error retires the channel. `exchange` copies the response to private memory, so the channel never reads the shared page. Then pass `report` to `verify_sev_snp_report_with_chain_ex` to check the signature. That function accepts only VMPL 0, which the example requests.

#### Request a report with its certificates

`tee_snp_extended_guest_request` also fills a certificate range. Build with `--boot-dma-shared=16384 --max-stack-bytes=65536` for this example. The host answers `0x100000000` in `words[1]` if the range is too small. Then send the identical request with more pages. Never seal it again. Accept the size hint only if it is larger than the last size and fits in the window. If `exchange` returns `false`, retire the channel.

```sx,snp-request
module guest
import core.tee {parse_snp_cert_table}

// `pages` holds the sealed request, a zero response page and two zero
// certificate pages. `dma` has the same length.
fn exchange(inout pages: MutSlice[u8]@host, inout dma: MutSlice[u8]@dma_shared, let u: cap Unsafe) -> bool {
    if pages.len != 16384usize || dma.len != 16384usize {
        return false;
    }
    copy_to_dma(pages[..], inout dma);
    var words = [0u64; 3];
    var certs = 1usize;
    for attempt in 0..100 {
        if tee_snp_extended_guest_request(inout dma, 0usize, 4096usize, 8192usize, certs, inout words[..]) != 0u64 {
            return false;
        }
        if words[1] == 0u64 {
            copy_from_dma(dma, inout pages);
            return true;
        }
        if words[1] == 0x100000000u64 {
            let needed = words[2];
            if needed <= (certs as u64) || needed > 2u64 {
                return false;
            }
            certs = needed as usize;
        } else if words[1] != 0x200000000u64 {
            return false;
        }
    }
    false
}

// Use the private copy only. Never trust `table.ark`.
fn has_vlek_chain(let pages: Slice[u8]) -> bool {
    match parse_snp_cert_table(pages[8192..]) {
        Option::None => false,
        Option::Some(table) => {
            let vlek = match table.vlek { Option::None => false, Option::Some(s) => true };
            let asvk = match table.ask { Option::None => false, Option::Some(s) => true };
            vlek && asvk
        }
    }
}
```

After `exchange` returns `true`, open `pages[4096..8192]` with the channel. Parse the certificate table from the private copy. To request a VLEK signature, seal the request with `snp_channel_seal_report_request_ex` and `SNP_KEY_SEL_VLEK`. Then call `verify_sev_snp_report_with_vlek_chain` with an ARK that you pinned, the expected `csp_id` and a current CRL. Never use the ARK from the table as the root.

#### Request a TDX quote

Build with `--boot-format=igvm --boot-tee=tdx --boot-dma-shared=16384 --max-stack-bytes=65536`. Get `report` from `tee_tdx_get_report`. The host can finish the request later, so the example polls the header and then copies the buffer once. After a failure it is not certain that the host has finished with the buffer, so the example gives it up in every case. QEMU accepts at most 128 KiB.

```sx,tdx-mmio
module quote
import core.tee {encode_tdx_get_quote_header, parse_tdx_get_quote_header, TDX_GET_QUOTE_STATUS_IN_FLIGHT, TDX_GET_QUOTE_STATUS_SUCCESS}

// Return the length of the quote at `buf[24..]`, or 0. After 0, do not use
// `dma` again.
fn request_quote(let report: Slice[u8]@host, inout buf: MutSlice[u8]@host,
                 inout dma: MutSlice[u8]@dma_shared, let u: cap Unsafe) -> usize {
    if report.len != 1024usize || buf.len != 16384usize || dma.len != 16384usize {
        return 0usize;
    }
    for i in 0..16384 {
        buf[i] = 0u8;
    }
    if !encode_tdx_get_quote_header(1024u32, inout buf[..24]) {
        return 0usize;
    }
    for i in 0..1024 {
        buf[24 + i] = report[i];
    }
    copy_to_dma(buf[..], inout dma);
    var words = [0u64; 1];
    if tee_tdx_get_quote(inout dma, 0usize, 16384usize, inout words[..]) != 0u64 || words[0] != 0u64 {
        return 0usize;
    }
    for attempt in 0..1000000 {
        let header = dma_read_pod[[u8; 24]](dma, 0usize);
        let pending = match parse_tdx_get_quote_header(header[..]) {
            Option::None => false,
            Option::Some(h) => h.status == TDX_GET_QUOTE_STATUS_IN_FLIGHT
        };
        if !pending {
            // Read the buffer once, and then use only the private copy.
            copy_from_dma(dma, inout buf);
            return match parse_tdx_get_quote_header(buf[..]) {
                Option::None => 0usize,
                Option::Some(h) => if h.status == TDX_GET_QUOTE_STATUS_SUCCESS { h.out_len as usize } else { 0usize }
            };
        }
    }
    0usize
}
```

The quote is unverified. Send it to a verifier with your nonce, or check it with `verify_tdx_quote_v5_with_pcs` as in the next example.

#### Verify a TDX Quote v5

Supply an authentic Intel root, current collateral and CRLs, and the current time. This policy requires a TD 1.5 quote without a service TD. Pass a 48-byte `expected_mrservicetd` to require a specific service TD instead.

```sx
module quote
import std.tee {verify_tdx_quote_v5_with_pcs, verified_tdx_v5_body_type}

fn accept(let quote: Slice[u8], let root: Slice[u8], let pck_crl: Slice[u8], let root_crl: Slice[u8],
          let signers: Slice[u8], let tcb_info: Slice[u8], let qe_identity: Slice[u8],
          copy now: u64, copy min_eval: u32, let nonce: Slice[u8], let mrtd: Slice[u8]) -> bool {
    let no_service = [0u8; 1];
    match verify_tdx_quote_v5_with_pcs(quote, root, pck_crl, root_crl, signers, tcb_info, qe_identity,
                                       now, min_eval, nonce, mrtd, true, no_service[..0]) {
        Option::None => false,
        Option::Some(id) => verified_tdx_v5_body_type(id) == 3u16
    }
}
```

This function rejects a TD that started on an `OutOfDate` TDX module, even if the current module is `UpToDate`. To handle that case (Intel `TD_RELAUNCH_ADVISED`), use `verify_tdx_quote_v5_with_pcs_ex` with a final argument of `true`. Set your own minimum launch SVN, because the collateral does not limit the age of the launch module. Accept the result only until you can relaunch the TD.

```sx
module appraisal
import std.tee {TdxPcsAppraisalV5, verify_tdx_quote_v5_with_pcs_ex, verified_tdx_v5_relaunch_tee_tcb_svn}

fn accept(let quote: Slice[u8], let root: Slice[u8], let pck_crl: Slice[u8], let root_crl: Slice[u8],
          let signers: Slice[u8], let tcb_info: Slice[u8], let qe_identity: Slice[u8],
          copy now: u64, copy min_eval: u32, let nonce: Slice[u8], let mrtd: Slice[u8],
          let launch_floor: [u8; 16]) -> bool {
    let no_service = [0u8; 1];
    match verify_tdx_quote_v5_with_pcs_ex(quote, root, pck_crl, root_crl, signers, tcb_info, qe_identity,
                                          now, min_eval, nonce, mrtd, true, no_service[..0], true) {
        Option::None => false,
        Option::Some(result) => match result {
            TdxPcsAppraisalV5::UpToDate(id) => true,
            TdxPcsAppraisalV5::RelaunchAdvised(id) => {
                let launch = verified_tdx_v5_relaunch_tee_tcb_svn(id);
                if launch[1] != launch_floor[1] {
                    return false;
                }
                for i in 0..16 {
                    if launch[i] < launch_floor[i] {
                        return false;
                    }
                }
                true
            }
        }
    }
}
```

### 11.5 Read-Only Snapshot Mapping (`MmapRo`) & Scoped Multi-Core Parallelism (`par_for_chunks`) (`v2.7`)

Load large read-only datasets or quantized model weights into an immutable-after-load private anonymous snapshot (`MmapRo[Root(p)]`) and fan out verified `@host` workers across disjoint `MutSlice` chunks with zero heap `Arc` and strict join-before-return guarantees. Define a concrete `@host` worker taking `(chunk_idx, inout dst, let shared...)`:

```sx
module par_worker_tour

fn scale_chunk(copy chunk_idx: usize, inout dst: MutSlice[i32], let weights: Slice[u8], copy factor: i32) {
    let base = chunk_idx * 4usize;
    for i in 0..dst.len {
        let idx = base + i;
        if idx < weights.len {
            dst[i] = (weights[idx] as i32) * factor;
        }
    }
}
```

With `capabilities = ["Thread", "Fs[ReadOnly, Root(\"/weights\")]"]` in `silex.toml`, pass `mmap_as_slice(m)` directly into `par_for_chunks` and close `m` once after join:

```sx,ignore
module par_mmap_tour

fn run_parallel_snapshot(
    let t: cap Thread,
    sink h: FileHandle[ReadOnly, Root("/weights")],
    inout out: MutSlice[i32]
) -> Result[(), i32] {
    let m = fs_mmap_ro(sink h, 67108864usize)?;
    let res = par_for_chunks(t, 4usize, 4usize, scale_chunk, inout out, mmap_as_slice(m), 3i32);
    let closed = mmap_close(sink m);
    match closed {
        Ok(_) => res,
        Err(e) => Result::Err(e),
    }
}
```

Attempting to close `MmapRo` while a borrowed `mmap_as_slice` view is still live is rejected at compile time (`E0204`):

```sx,compile_fail
module mmap_uaf_fail

fn bad_close(sink m: MmapRo[Root("/weights")]) -> u8 {
    let s = mmap_as_slice(m);
    let _ = mmap_close(sink m);
    s[0]
}
```

Use `fs_mmap_ro_strict` (`v2.12`) to reject a source file whose ownership, links or mode let other local users change it. It has the same signature. The file must belong to root or the effective user, have one link, and have no group or other write bit, setuid bit or setgid bit. The runtime compares two POSIX `fstat` observations of the open descriptor, one before and one after the copy. It returns EPERM (1) for a violation or if the ownership, link count, mode, size or timestamps change. It does not inspect non-POSIX access control lists. It does not prevent writes through a writable descriptor or mapping that existed before the call, and two equal observations do not prove that no write occurred. If the content must be authenticated, verify a cryptographic digest or signature over the sealed snapshot bytes. With `capabilities = ["Fs[ReadOnly, Root(\"/policy\")]"]` in `silex.toml`:

```sx,ignore
module strict_weights

fn load_policy(sink h: FileHandle[ReadOnly, Root("/policy")]) -> Result[u8, i32] {
    let m = fs_mmap_ro_strict(sink h, 1048576usize)?;
    let view = mmap_as_slice(m);
    let first = view[0];
    let closed = mmap_close(sink m);
    match closed {
        Ok(_) => Result::Ok(first),
        Err(e) => Result::Err(e),
    }
}
```

### 11.6 GPU Evidence with an Explicit Revocation Policy (`v2.12`)

`std.tee::verify_gpu_evidence_v2` checks a CRL for each certificate edge that you select. Bit `i` of the mask selects the edge where certificate `i + 1` issues certificate `i`, and the leaf is certificate 0. The root edge is mandatory. Concatenate one DER CRL per selected edge, in order from the root to the leaf. This example selects all four edges of a chain with five certificates:

```sx
module gpu_edges
import std.tee {verify_gpu_evidence_v2};

fn all_edges_current(
    let evidence: Slice[u8],
    let root_der: Slice[u8],
    let edge_crls_der: Slice[u8],
    copy now_utc_secs: u64,
    let nonce: Slice[u8],
    let measurements_sha384: Slice[u8]
) -> bool {
    match verify_gpu_evidence_v2(
        evidence, root_der, edge_crls_der, 15u8, now_utc_secs, nonce, measurements_sha384
    ) {
        Option::None => false,
        Option::Some(id) => id.all_edges_covered()
    }
}
```

If an issuer in your device chain cannot sign CRLs, clear that edge's bit and compare `covered_edge_mask()` with your policy. Edges outside the mask are not checked for revocation.

### 11.7 Enclave Hashes, Certificate Tables and Strict TLS Clients (`v2.20`)

The `@enclave` functions of `std.crypto.hash` need no capability, because the digest and the result stay in enclave memory. `update` returns `false` if the message is too long. Wipe the state after use.

```sx
module enclave_digest
import std.crypto.hash {sha384_enclave_init, sha384_enclave_update, sha384_enclave_finalize, sha384_enclave_wipe};

fn digest(
    let header: Slice[u8]@enclave,
    let body: Slice[u8]@enclave,
    inout out: [u8; 48]@enclave
) -> bool@enclave {
    var st = sha384_enclave_init();
    var ok = sha384_enclave_update(inout st, header);
    if ok {
        ok = sha384_enclave_update(inout st, body);
    }
    out = sha384_enclave_finalize(st);
    sha384_enclave_wipe(inout st);
    ok
}
```

`hmac_sha256_enclave`, `hkdf_expand_sha256_enclave` and their SHA-384 versions take an `@enclave` message or `info`. `aes128_gcm_seal_enclave` and `aes128_gcm_open_enclave` work like the AES-256-GCM functions, with a 16-byte key. All of these need `cap Declassify`.

Verify a SEV-SNP report with the certificate table that the host sent. The ARK, the CRL and the expected values must come from your own policy. `challenge` is the fresh 64-byte value that you asked the guest to put in the report, and `measurement` has 48 bytes. The value `0u8` selects Milan and Genoa.

```sx
module snp_table
import std.tee {verify_sev_snp_report_with_cert_table};

fn admitted(
    let raw_report: Slice[u8],
    let cert_table: Slice[u8],
    let trusted_ark_der: Slice[u8],
    let ask_crl_der: Slice[u8],
    copy now_utc_secs: u64,
    let challenge: Slice[u8],
    let measurement: Slice[u8],
    copy min_tcb: u64
) -> bool {
    match verify_sev_snp_report_with_cert_table(
        raw_report, cert_table, trusted_ark_der, ask_crl_der, now_utc_secs,
        0u8, challenge, measurement, min_tcb
    ) {
        Option::None => false,
        Option::Some(_) => true
    }
}
```

A strict TLS client can check the SPIFFE ID of its server. Start the connection with `tls_client_init_pinned_strict` or `tls_client_init_mtls_strict`. After `TlsStep::Connected`, and before you send data, call `tls_server_peer_spiffe_id`. The mask `1u8` allows only the first anchor.

```sx
module workload_client
import std.tls {TlsWireBuf, tls_server_peer_spiffe_id};
import std.crypto.x509 {X509Error};

fn server_is(let w: TlsWireBuf, let expected_id: Slice[u8]) -> bool {
    let domain = b"example.org";
    var id = [0u8; 256];
    var id_len = 0usize;
    match tls_server_peer_spiffe_id(w, domain[..], 1u8, inout id[..], inout id_len) {
        Ok(true) => ct_eq_bytes(id[..id_len], expected_id) == 1u8,
        Ok(false) => false,
        Err(_) => false
    }
}
```

For these M154 initializers, the server certificate must also match the host name or IP address of the connection. The handshake does not check a CRL. See the [specification](SPEC.md) for that step.

---

### 11.8 Sealed storage, SPIFFE servers and P-384 (`v2.21`)

Use `hkdf_expand_label_sha256_enclave` or `hkdf_expand_label_sha384_enclave` for an enclave label and context. Omit the `tls13 ` prefix. To store data, call `tee_seal_enclave_blob_v1` with fresh salt and nonce from `cap Rng`. Stop if the RNG fails. For `tee_open_enclave_blob_v1`, use one stable private copy and the same binding. Read plaintext only on success. See the [guest and rollback rules](SPEC.md#enclave-labels-and-sealed-storage-m156).

For a URI-only server, first check the domain syntax. This function checks only the domain.

```sx
module service_identity
import std.crypto.x509 {x509_valid_trust_domain};

pub fn valid_domain(let name: Slice[u8]) -> bool {
    x509_valid_trust_domain(name)
}
```

Use `tls_client_init_spiffe_strict` with `tls_client_step_spiffe`, or `tls_client_init_mtls_spiffe_strict` with `tls_client_step_mtls_spiffe`. For `spiffe://example.org/ns/a/sa/svc1`, pass `example.org` and `/ns/a/sa/svc1` separately. An empty path permits the entire domain. Set only the mask bits for trusted issuers.

Use `ecdsa_p384_public_key` with a 97-byte output and `ecdsa_p384_sign_rfc6979` with a 48-byte digest and at least 104 bytes of DER space. For a TLS server with `TlsSignKeyKind::EcdsaP384`, pass a 48-byte enclave key to `tls_server_step_with_key`. Add the new variant to exhaustive matches.

### 11.9 TLS 1.3 negotiation and resumption (`v2.22`)

Configure ALPN after initialization and before the first poll. Each protocol starts with a one-byte length. For HTTP/2, pass `[2u8, 104u8, 50u8]` as a slice to `tls_set_alpn(inout w, inout s, protocols, true, d)`. Continue only on `TlsStep::Continue`. Check the negotiated value after connection.

```sx
module negotiated_protocol
import std.tls {TlsWireBuf, tls_alpn_protocol};

fn uses_http2(let w: TlsWireBuf) -> bool {
    var out = [0u8; 64];
    var n = 0usize;
    tls_alpn_protocol(w, inout out[..], inout n) && n == 2usize &&
        out[0] == 104u8 && out[1] == 50u8
}
```

For an offline OCSP check, pass the authenticated direct issuer and a trusted UTC time in seconds. Only `Good` permits use. To require a fresh server staple, call `tls_client_request_ocsp_staple(inout w, inout s, true, d)` before the first poll of a full handshake. The server supplies DER to `tls_server_step_with_ocsp`.

```sx
module leaf_status
import std.crypto.x509 {X509RevocationStatus, x509_verify_ocsp};
import std.tls {TlsWireBuf, tls_server_ocsp_verified};

fn good(let leaf: Slice[u8], let issuer: Slice[u8], let der: Slice[u8], copy now: u64) -> bool {
    match x509_verify_ocsp(leaf, issuer, der, now) {
        Ok(X509RevocationStatus::Good) => true,
        _ => false
    }
}

fn verified_staple(let w: TlsWireBuf) -> bool {
    tls_server_ocsp_verified(w)
}
```

For `psk_dhe_ke`, start with a full strict handshake that permits resumption. Use `tls_read_with_ticket` to fill a `tls_ticket_empty()` value in enclave memory. Check `tls_ticket_valid`, then call `tls_client_init_resumed_strict(inout w, inout s, inout entropy, sink t, anchors, lengths, dns, false, now, d)` once with fresh entropy. Initialization and configuration need `d: cap Declassify`. Drop any unused ticket.

```sx
module reconnect
import std.tls {TlsWireBuf, TlsResumptionTicket, tls_is_resumed, tls_ticket_drop};

fn discard(sink t: TlsResumptionTicket@enclave) {
    tls_ticket_drop(sink t);
}

fn resumed(let w: TlsWireBuf) -> bool {
    tls_is_resumed(w)
}
```

Offer the same ALPN choice again. Continue with the strict client's normal poll and allow a full handshake if the server declines the ticket. Wait for `Connected` before application data. Check `tls_is_resumed` before using resumed identity accessors. A policy that requires a staple needs a full handshake.

## 12. Known Limitations (`v2.22.0`)

The following features are intentionally out of scope for `v2.22.0`:

- **TLS limitations.** TLS 1.2, HelloRetryRequest, 0-RTT and post-handshake authentication remain out of scope. The caller selects the revocation policy. Use the M157 initializers for servers with only a SPIFFE URI SAN.
- **Vulkan and VNNI hardware tests:** `runtime/silex_gpu_rt_vk.c` loads `--emit=spv-bin` modules on 64-bit Linux and is tested only with a mock driver. The host must authenticate each module against a trusted `spirv_sha256`, because the runtime does not sandbox shaders. The `x86-64-vnni-int8` and `x86-64-avx512-vnni` profiles are checked by disassembly and simulated CPUID values, not on a physical CPU with those instructions.
- **Physical GPU/TEE hardware CI & IGVM device access:** `runtime/silex_gpu_rt_cuda.c` is mock-`libcuda`/mock-NVML CI-verified on macOS and Linux (not physical-GPU hardware-tested) and keeps `REAL + CONFIDENTIAL` sessions attest-only until `silex_gpu_session_activate_confidential` succeeds in an opt-in build that links `runtime/silex_gpu_cc_verifier.sx` (`SXGA` v1 SPDM 1.1 evidence verified offline for **NVIDIA Hopper** via `std.tee::verify_gpu_evidence_v1 -> Option[VerifiedGpuIdentity]` and **NVIDIA Blackwell** 5-cert `DiceTcbInfo` `.5.4.1.1` via `std.tee::verify_blackwell_gpu_evidence_v1 -> Option[VerifiedBlackwellGpuIdentity]`; Blackwell `MultiTcbInfo` `.5.4.5`, SPDM 1.2, `NVDAOD` opaque v2 and physical-GPU compute launches remain deferred to `v2.23.0+`). `std.tee` provides offline AMD Milan/Genoa (v2/v3/v5) and AMD Turin (v3/v5) ARK→ASK→VCEK + complete direct ASK CRL verification (`verify_sev_snp_report_with_chain_ex`) and Intel TDX DCAP Quote v4 mandatory dual-CRL (`verify_tdx_quote_v4_with_crls`) plus offline signed Intel PCS `TcbInfo` v3 / `QEIdentity` v2 verification (`verify_tdx_quote_v4_with_pcs -> Option[VerifiedTdxPcsIdentity]`, and `verify_tdx_quote_v5_with_pcs -> Option[VerifiedTdxPcsIdentityV5]` for Quote v5) against caller-pinned roots (AMD Venice and physical TEE silicon execution remain deferred). Freestanding `x86_64-unknown-none-elf` provides pure-Rust IGVM v1 guest packaging for both SEV-SNP (`--boot-tee=sev-snp`) and Intel TDX (`--boot-tee=tdx`) plus `tee_vmgexit`, `tee_pvalidate`, allowlisted `tee_tdcall` `{1, 3, 4, 6}`, and `tee_tdcall_rtmr_extend` (verified via independent parsers and `llvm-objdump`). Shared-window fault handlers terminate the guest. General instruction emulation, extended TD 1.5 Quote v5 evidence with `body_type = 4`, `KEY_SEL` values other than 1 and 2, VLEK verification for AMD Turin, a full SEV-SNP certificate chain check inside one IGVM guest image, interrupt-driven completion of TDX `GetQuote` (the guest must poll), and tests on physical SEV-SNP, TDX or NVIDIA hardware remain deferred.
- **Packed SIMD on SPIR-V:** Portable SIMD supports `v4f32`, `v8f32`, `v8f16`, `v8bf16`, `v16i8`, and `v4i32` on CPU backends with strictly non-wrapping scaled-loop bounds/overflow elision; unsupported packed `v8bf16` and `v4i32` operations on SPIR-V reject upfront with `E0604_UNSUPPORTED_TARGET`.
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
