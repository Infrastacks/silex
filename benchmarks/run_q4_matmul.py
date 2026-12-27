"""Compare packed Q4 dot products and per-column bf16 scales on native CPUs."""

import ctypes as ct
import os
from pathlib import Path
import statistics
import tempfile
import time

from run_v2_2_benchmarks import ROOT, SILEXC, run

C = r"""
#include <stdint.h>
#include <stddef.h>
#include <string.h>

void q4_matmul(const int8_t *a, size_t na, const uint8_t *w, size_t nw,
               const uint16_t *scales, size_t ns, uint32_t *out, size_t no,
               size_t rows, size_t cols, size_t blocks) {
    size_t k = blocks * 16;
    for (size_t i = 0; i < rows; ++i) {
        for (size_t j = 0; j < cols; ++j) {
            uint32_t acc = 0;
            for (size_t p = 0; p < k; p += 2) {
                uint8_t b = w[(j*k+p)/2];
                acc += a[i*k+p] * ((b & 15) - 8);
                acc += a[i*k+p+1] * ((b >> 4) - 8);
            }
            uint32_t bits = (uint32_t)scales[j] << 16;
            float scale;
            memcpy(&scale, &bits, 4);
            float y = (int32_t)acc * scale;
            memcpy(&out[i*cols+j], &y, 4);
        }
    }
}
"""

RUST = r"""
#[unsafe(no_mangle)]
pub unsafe extern "C" fn q4_matmul(
    a: *const i8, na: usize, w: *const u8, nw: usize,
    scales: *const u16, ns: usize, out: *mut u32, no: usize,
    rows: usize, cols: usize, blocks: usize,
) {
    // The caller owns four disjoint buffers for the duration of this call.
    let a = unsafe { std::slice::from_raw_parts(a, na) };
    let w = unsafe { std::slice::from_raw_parts(w, nw) };
    let scales = unsafe { std::slice::from_raw_parts(scales, ns) };
    let out = unsafe { std::slice::from_raw_parts_mut(out, no) };
    let k = blocks * 16;
    for i in 0..rows {
        for j in 0..cols {
            let mut acc = 0i32;
            for p in 0..k/2 {
                let b = w[j*k/2+p];
                let x = &a[i*k+2*p..][..2];
                acc = acc.wrapping_add(i32::from(x[0]) * (i32::from(b & 15)-8));
                acc = acc.wrapping_add(i32::from(x[1]) * (i32::from(b >> 4)-8));
            }
            let scale = f32::from_bits(u32::from(scales[j]) << 16);
            out[i*cols+j] = (acc as f32 * scale).to_bits();
        }
    }
}
"""


def compare(libs, rows, cols, blocks, iterations):
    k = blocks * 16
    a = (ct.c_int8 * (rows * k))(*(i * 37 + i // 13 for i in range(rows * k)))
    w = (ct.c_uint8 * (cols * k // 2))(*(i * 71 + i // 7 for i in range(cols * k // 2)))
    scales = (ct.c_uint16 * cols)(*(0x3e80 + i * 19 for i in range(cols)))
    print(f"Q4 {rows}x{cols}, K={k}")
    reference = None
    for name, lib in libs.items():
        out = (ct.c_uint32 * (rows * cols))()
        fn = lib.q4_matmul
        fn.restype = None
        fn.argtypes = [ct.c_void_p, ct.c_size_t] * 4 + [ct.c_size_t] * 3
        args = (a, len(a), w, len(w), scales, cols, out, len(out), rows, cols, blocks)
        fn(*args)
        if reference is None:
            reference = bytes(out)
        elif bytes(out) != reference:
            raise ValueError(f"{name} output differs from Clang")
        if iterations:
            samples = []
            for _ in range(iterations):
                start = time.perf_counter_ns()
                fn(*args)
                samples.append(time.perf_counter_ns() - start)
            print(f"{name:12} {2 * rows * cols * k / statistics.median(samples):.2f} GOPS")


def build_libraries(td, kernel, c_source, rust_source, cflags=()):
    compiler = os.environ.get("SILEXC", str(SILEXC))
    (td / "ref.c").write_text(c_source)
    (td / "ref.rs").write_text(rust_source)
    run(["clang", "-O3", *cflags, "-shared", "-fPIC", "ref.c", "-o", "clang.so"], cwd=td)
    run(["rustc", "--edition=2024", "-C", "opt-level=3", "--crate-type=cdylib",
         "ref.rs", "-o", "rust.so"], cwd=td)
    for mode in ["dev", "release"]:
        run([compiler, "build", str(ROOT / f"benchmarks/systems/{kernel}.sx"),
             "--no-cache", "--emit=obj", f"--{mode}", "--out", str(td / mode)])
        obj = td / mode / f"{kernel}.o"
        run(["clang", "-shared", str(obj), "-o", f"{mode}.so"], cwd=td)
        run(["strip", "-x", str(obj)], cwd=td)
        print(f"{mode:12} stripped object {obj.stat().st_size} B")
    return {name: ct.CDLL(str(td / f"{name}.so"))
            for name in ["clang", "rust", "dev", "release"]}


def main():
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        libs = build_libraries(Path(tmp), "q4_matmul", C, RUST)
        compare(libs, 3, 11, 3, 0)
        compare(libs, 64, 64, 64, 51)


if __name__ == "__main__":
    main()
