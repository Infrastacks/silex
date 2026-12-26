#!/usr/bin/env python3
"""Reproducible Silex v2.2.0 benchmarks:
1. Quantized Q8_0 matmul (`benchmarks/systems/q8_matmul.sx`) — Silex dev vs Silex release
   vs safe Rust (-C opt-level=3) vs C (clang -O3) with bit-exact output parity.
2. Freestanding x86-64 PVH micro-VM image (`examples/freestanding_vm/main.sx`).
"""

from __future__ import annotations

import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SILEXC = ROOT / "target" / "release" / "silexc"


def run(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    merged["SILEX_CACHE_DIR"] = ""
    if env:
        merged.update(env)
    return subprocess.run(cmd, cwd=cwd, env=merged, check=True, text=True, capture_output=True)


def median_compile_ms(cmd: list[str], out_dir: Path, runs: int = 5) -> float:
    times: list[float] = []
    for i in range(runs):
        run_out = out_dir / f"run_{i}"
        run_out.mkdir(parents=True, exist_ok=True)
        full_cmd = [str(run_out) if arg == "__OUT__" else arg for arg in cmd]
        t0 = time.perf_counter_ns()
        run(full_cmd)
        t1 = time.perf_counter_ns()
        times.append((t1 - t0) / 1e6)
    return statistics.median(times)


C_REF_SRC = r"""
#include <stddef.h>
#include <stdint.h>

void q8_matmul_c(
    const int8_t *a, size_t a_len,
    const int8_t *bt, size_t bt_len,
    int32_t *out, size_t out_len,
    size_t rows, size_t cols, size_t blocks
) {
    (void)a_len; (void)bt_len; (void)out_len;
    for (size_t i = 0; i < rows; i++) {
        for (size_t j = 0; j < cols; j++) {
            int32_t acc = 0;
            for (size_t k = 0; k < blocks; k++) {
                const int8_t *x = a + (i * blocks + k) * 16;
                const int8_t *y = bt + (j * blocks + k) * 16;
                for (size_t lane = 0; lane < 16; lane++) {
                    acc += (int32_t)x[lane] * (int32_t)y[lane];
                }
            }
            out[i * cols + j] = acc;
        }
    }
}
"""

RUST_REF_SRC = r"""
#![crate_type = "staticlib"]

#[unsafe(no_mangle)]
pub extern "C" fn q8_matmul_rust(
    a_ptr: *const i8, a_len: usize,
    bt_ptr: *const i8, bt_len: usize,
    out_ptr: *mut i32, out_len: usize,
    rows: usize, cols: usize, blocks: usize,
) {
    let a = unsafe { core::slice::from_raw_parts(a_ptr, a_len) };
    let bt = unsafe { core::slice::from_raw_parts(bt_ptr, bt_len) };
    let out = unsafe { core::slice::from_raw_parts_mut(out_ptr, out_len) };
    for i in 0..rows {
        for j in 0..cols {
            let mut acc: i32 = 0;
            for k in 0..blocks {
                let x_off = (i * blocks + k) * 16;
                let y_off = (j * blocks + k) * 16;
                let x = &a[x_off..x_off + 16];
                let y = &bt[y_off..y_off + 16];
                for lane in 0..16 {
                    acc = acc.wrapping_add((x[lane] as i32).wrapping_mul(y[lane] as i32));
                }
            }
            out[i * cols + j] = acc;
        }
    }
}
"""

HARNESS_C_SRC = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

extern void q8_matmul(
    const int8_t *a, size_t a_len,
    const int8_t *bt, size_t bt_len,
    int32_t *out, size_t out_len,
    size_t rows, size_t cols, size_t blocks
);

extern void q8_matmul_c(
    const int8_t *a, size_t a_len,
    const int8_t *bt, size_t bt_len,
    int32_t *out, size_t out_len,
    size_t rows, size_t cols, size_t blocks
);

extern void q8_matmul_rust(
    const int8_t *a, size_t a_len,
    const int8_t *bt, size_t bt_len,
    int32_t *out, size_t out_len,
    size_t rows, size_t cols, size_t blocks
);

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

typedef void (*matmul_fn)(
    const int8_t *, size_t, const int8_t *, size_t,
    int32_t *, size_t, size_t, size_t, size_t
);

static void bench(
    const char *label, matmul_fn fn,
    const int8_t *a, size_t a_len,
    const int8_t *bt, size_t bt_len,
    int32_t *out, const int32_t *ref, size_t out_len,
    size_t rows, size_t cols, size_t blocks,
    int iters
) {
    // Warmup + parity check
    memset(out, 0, out_len * sizeof(int32_t));
    fn(a, a_len, bt, bt_len, out, out_len, rows, cols, blocks);
    if (ref != NULL && memcmp(out, ref, out_len * sizeof(int32_t)) != 0) {
        fprintf(stderr, "PARITY MISMATCH in %s!\n", label);
        exit(2);
    }
    for (int w = 0; w < 5; w++) {
        fn(a, a_len, bt, bt_len, out, out_len, rows, cols, blocks);
    }
    uint64_t *samples = (uint64_t *)malloc((size_t)iters * sizeof(uint64_t));
    for (int i = 0; i < iters; i++) {
        uint64_t t0 = now_ns();
        fn(a, a_len, bt, bt_len, out, out_len, rows, cols, blocks);
        uint64_t t1 = now_ns();
        samples[i] = t1 - t0;
    }
    qsort(samples, (size_t)iters, sizeof(uint64_t), cmp_u64);
    double p50_us = (double)samples[iters / 2] / 1000.0;
    double p99_us = (double)samples[(iters * 99) / 100] / 1000.0;
    double macs = (double)rows * (double)cols * (double)(blocks * 16);
    double gops = (macs * 2.0) / ((double)samples[iters / 2]); // GMAC*2 = GOPS (ns -> G/s)
    printf("%-16s p50=%.2f us  p99=%.2f us  throughput=%.2f GOPS\n", label, p50_us, p99_us, gops);
    free(samples);
}

int main(int argc, char **argv) {
    size_t rows = (argc > 1) ? (size_t)atol(argv[1]) : 64;
    size_t cols = (argc > 2) ? (size_t)atol(argv[2]) : 64;
    size_t blocks = (argc > 3) ? (size_t)atol(argv[3]) : 64; // K = blocks * 16 = 1024
    int iters = (argc > 4) ? atoi(argv[4]) : 51;

    size_t k_dim = blocks * 16;
    size_t a_len = rows * k_dim;
    size_t bt_len = cols * k_dim;
    size_t out_len = rows * cols;

    int8_t *a = (int8_t *)malloc(a_len);
    int8_t *bt = (int8_t *)malloc(bt_len);
    int32_t *ref = (int32_t *)malloc(out_len * sizeof(int32_t));
    int32_t *out = (int32_t *)malloc(out_len * sizeof(int32_t));

    uint32_t s = 0x12345678u;
    for (size_t i = 0; i < a_len; i++) {
        s = s * 1664525u + 1013904223u;
        a[i] = (int8_t)((int32_t)((s >> 24) & 0xFF) - 128);
    }
    for (size_t i = 0; i < bt_len; i++) {
        s = s * 1664525u + 1013904223u;
        bt[i] = (int8_t)((int32_t)((s >> 24) & 0xFF) - 128);
    }

    q8_matmul_c(a, a_len, bt, bt_len, ref, out_len, rows, cols, blocks);

    printf("Matrix: %zux%zu x %zu (blocks=%zu, K=%zu, iters=%d)\n", rows, cols, k_dim, blocks, k_dim, iters);
    bench("silex", q8_matmul, a, a_len, bt, bt_len, out, ref, out_len, rows, cols, blocks, iters);
    bench("rust-O3", q8_matmul_rust, a, a_len, bt, bt_len, out, ref, out_len, rows, cols, blocks, iters);
    bench("clang-O3", q8_matmul_c, a, a_len, bt, bt_len, out, ref, out_len, rows, cols, blocks, iters);

    free(a); free(bt); free(ref); free(out);
    return 0;
}
"""


def main() -> None:
    if not SILEXC.exists():
        print(f"Missing {SILEXC}; run `cargo build --release -p silexc` first.", file=sys.stderr)
        sys.exit(1)

    ver = run([str(SILEXC), "--version"]).stdout.strip()
    print(f"Host: {platform.machine()} {platform.system()} {platform.release()} | {ver}")

    with tempfile.TemporaryDirectory(prefix="silex_v22_bench_") as tmp:
        td = Path(tmp)
        q8_sx = ROOT / "benchmarks" / "systems" / "q8_matmul.sx"
        vm_sx = ROOT / "examples" / "freestanding_vm" / "main.sx"

        # 1. Compile Silex dev & release q8_matmul
        dev_out = td / "silex_dev"
        rel_out = td / "silex_rel"
        dev_compile_ms = median_compile_ms(
            [str(SILEXC), "build", str(q8_sx), "--no-cache", "--emit=obj,lib", "--out", "__OUT__"],
            dev_out,
        )
        rel_compile_ms = median_compile_ms(
            [str(SILEXC), "build", str(q8_sx), "--release", "--no-cache", "--emit=obj,lib", "--out", "__OUT__"],
            rel_out,
        )
        dev_lib = dev_out / "run_0" / "libq8_matmul.a"
        rel_lib = rel_out / "run_0" / "libq8_matmul.a"
        dev_obj = dev_out / "run_0" / "q8_matmul.o"
        rel_obj = rel_out / "run_0" / "q8_matmul.o"

        # Stripped object sizes
        dev_stripped = td / "q8_dev_stripped.o"
        rel_stripped = td / "q8_rel_stripped.o"
        shutil.copyfile(dev_obj, dev_stripped)
        shutil.copyfile(rel_obj, rel_stripped)
        run(["strip", "-x", str(dev_stripped)])
        run(["strip", "-x", str(rel_stripped)])

        print(f"\n[q8_matmul.sx] dev compile={dev_compile_ms:.2f} ms, stripped .o={dev_stripped.stat().st_size} B")
        print(f"[q8_matmul.sx] release compile={rel_compile_ms:.2f} ms, stripped .o={rel_stripped.stat().st_size} B")

        # 2. Build C and Rust references + harnesses
        c_ref = td / "ref.c"
        rs_ref = td / "ref.rs"
        harness_c = td / "harness.c"
        c_ref.write_text(C_REF_SRC)
        rs_ref.write_text(RUST_REF_SRC)
        harness_c.write_text(HARNESS_C_SRC)

        c_obj = td / "ref_c.o"
        rs_lib = td / "libref_rs.a"
        run(["clang", "-O3", "-c", str(c_ref), "-o", str(c_obj)])
        run(["rustc", "--edition=2024", "-C", "opt-level=3", "-o", str(rs_lib), str(rs_ref)])

        bench_dev = td / "bench_dev"
        bench_rel = td / "bench_rel"
        run(["clang", "-O3", str(harness_c), str(c_obj), str(rs_lib), str(dev_lib), "-o", str(bench_dev)])
        run(["clang", "-O3", str(harness_c), str(c_obj), str(rs_lib), str(rel_lib), "-o", str(bench_rel)])

        print("\n--- Silex DEV (--dev / Cranelift) vs Rust -O3 vs Clang -O3 ---")
        print(run([str(bench_dev), "64", "64", "64", "51"]).stdout.strip())
        print("\n--- Silex RELEASE (--release / LLVM -O3) vs Rust -O3 vs Clang -O3 ---")
        print(run([str(bench_rel), "64", "64", "64", "51"]).stdout.strip())
        print(run([str(bench_rel), "128", "128", "64", "25"]).stdout.strip())

        # 3. Freestanding PVH micro-VM build time & exact ELF64 image size
        pvh_out = td / "pvh"
        pvh_compile_ms = median_compile_ms(
            [
                str(SILEXC), "build", str(vm_sx),
                "--freestanding", "--release", "--no-cache",
                "--target=x86_64-unknown-none-elf",
                "--emit=exe", "--boot-format=pvh",
                "--out", "__OUT__",
            ],
            pvh_out,
        )
        pvh_bin = pvh_out / "run_0" / "freestanding_vm"
        if not pvh_bin.exists():
            # Fallback: find emitted executable in run_0
            cands = [p for p in (pvh_out / "run_0").iterdir() if p.is_file() and p.suffix == ""]
            pvh_bin = cands[0]
        print(f"\n[freestanding_vm/main.sx PVH] release compile={pvh_compile_ms:.2f} ms, image={pvh_bin.stat().st_size} B")


if __name__ == "__main__":
    main()
