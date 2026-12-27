"""Check exact BF16 outputs before timing eight-lane matrix products."""

import ctypes as ct
from pathlib import Path
import random
import statistics
import tempfile
import time

from run_q4_matmul import ROOT, build_libraries

C = r"""
#include <stdint.h>
#include <stddef.h>
#include <string.h>

static float widen(uint16_t h) {
    uint32_t bits = (uint32_t)h << 16;
    float f;
    memcpy(&f, &bits, 4);
    return f;
}

void bf16_matmul(const uint16_t *a, size_t na, const uint16_t *b, size_t nb,
                 uint16_t *out, size_t no, size_t rows, size_t cols, size_t blocks) {
    size_t k = blocks * 8;
    for (size_t i = 0; i < rows; ++i) {
        for (size_t j = 0; j < cols; ++j) {
            float s[8] = {0};
            for (size_t p = 0; p < k; p += 8)
                for (size_t l = 0; l < 8; ++l)
                    s[l] += widen(a[i*k+p+l]) * widen(b[j*k+p+l]);
            float f = ((s[0]+s[1])+(s[2]+s[3])) + ((s[4]+s[5])+(s[6]+s[7]));
            uint32_t u;
            memcpy(&u, &f, 4);
            out[i*cols+j] = (u & 0x7fffffff) > 0x7f800000 ? 0x7fc0
                : (u + 0x7fff + ((u >> 16) & 1)) >> 16;
        }
    }
}
"""

RUST = r"""
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bf16_matmul(
    a: *const u16, na: usize, b: *const u16, nb: usize, out: *mut u16, no: usize,
    rows: usize, cols: usize, blocks: usize,
) {
    // The harness supplies three disjoint buffers and their element counts.
    let a = unsafe { std::slice::from_raw_parts(a, na) };
    let b = unsafe { std::slice::from_raw_parts(b, nb) };
    let out = unsafe { std::slice::from_raw_parts_mut(out, no) };
    let widen = |h: u16| f32::from_bits(u32::from(h) << 16);
    let k = blocks * 8;
    for i in 0..rows {
        for j in 0..cols {
            let mut s = [0.0f32; 8];
            for p in (0..k).step_by(8) {
                for l in 0..8 {
                    s[l] += widen(a[i*k+p+l]) * widen(b[j*k+p+l]);
                }
            }
            let f = ((s[0]+s[1])+(s[2]+s[3])) + ((s[4]+s[5])+(s[6]+s[7]));
            let u = f.to_bits();
            out[i*cols+j] = if f.is_nan() { 0x7fc0 }
                else { (u.wrapping_add(0x7fff + ((u >> 16) & 1)) >> 16) as u16 };
        }
    }
}
"""


def compare(libs, rows, cols, blocks, iterations=0, edge=None, offset=False):
    k = blocks * 8
    rng = random.Random(86)

    def matrix(n):
        return (ct.c_uint16 * n)(*(rng.randrange(0x3b00, 0x4300) |
                                   (rng.getrandbits(1) << 15) for _ in range(n)))

    def buffer(n, values=()):
        array = ct.c_uint16 * n
        if not offset:
            return array(*values)
        storage = ct.create_string_buffer(2 * n + 16)
        start = (2 - ct.addressof(storage)) % 16
        view = array.from_buffer(storage, start)
        view[:len(values)] = values
        return view

    if edge:
        left, right, expected = edge
        a = buffer(k, left)
        b = buffer(cols * k, (right + [0] * (k - len(right))) * cols)
        reference = [expected] * cols
    else:
        print(f"BF16 {rows}x{cols}, K={k}")
        a, b = matrix(rows * k), matrix(cols * k)
        reference = None
    for name, lib in libs.items():
        out = buffer(rows * cols, [0xdead] * (rows * cols))
        fn = lib.bf16_matmul
        fn.restype = None
        fn.argtypes = [ct.c_void_p, ct.c_size_t] * 3 + [ct.c_size_t] * 3
        args = (a, len(a), b, len(b), out, len(out), rows, cols, blocks)
        fn(*args)
        if reference is None:
            reference = list(out)
        for index, (got, want) in enumerate(zip(out, reference)):
            if got != want:
                raise ValueError(f"{name} output {index}: {got:#06x} != {want:#06x}")
        if iterations:
            samples = []
            for _ in range(iterations):
                start = time.perf_counter_ns()
                fn(*args)
                samples.append(time.perf_counter_ns() - start)
            print(f"{name:12} {2 * rows * cols * k / statistics.median(samples):.2f} GFLOPS")


def main():
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        libs = build_libraries(Path(tmp), "bf16_matmul", C, RUST, ["-ffp-contract=off"])
        for edge in [
            ([0x3f80, 0x3b80], [0x3f80, 0x3f80], 0x3f80),
            ([0x3f81, 0x3b80], [0x3f80, 0x3f80], 0x3f82),
            ([0x7f7f, 0x7b00], [0x3f80, 0x3f80], 0x7f80),
            ([0xff7f, 0xfb00], [0x3f80, 0x3f80], 0xff80),
            ([0x7f7f], [0x4000], 0x7f80),
            ([0x0080], [0x3f00], 0x0040),
            ([0xff81], [0x3f80], 0x7fc0),
        ]:
            for cols in (1, 4, 5):
                for offset in (False, True):
                    compare(libs, 1, cols, 1, edge=edge, offset=offset)
        print("BF16 edge cases passed for 1x1, 1x4, 1x5, including 2-byte offsets")
        compare(libs, 5, 13, 3)
        compare(libs, 2, 3, 65)
        compare(libs, 128, 128, 64, 21)


if __name__ == "__main__":
    main()
