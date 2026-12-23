# Compiler dependency licenses

All 44 external packages in the workspace lockfile (100%) offer permissive
terms compatible with `Apache-2.0 OR MIT`. The OSI-approved licenses used here
are [Apache-2.0](https://opensource.org/license/apache-2-0),
[MIT](https://opensource.org/license/mit), [Zlib](https://opensource.org/license/zlib)
and [Unicode-3.0](https://opensource.org/license/unicode-3.0). Select MIT for
memchr. Retain the additional Unicode notice for unicode-ident. The
[LLVM exception](https://spdx.org/licenses/LLVM-exception.html) grants extra
permissions under Apache-2.0. Each dependency keeps its own license and notices.

The table preserves the license strings from
`cargo metadata --offline --locked --format-version 1`, including the legacy
`MIT/Apache-2.0` spelling for a choice of licenses. The two cranelift-assembler-x64
packages omit the repository field. Their packaged Git revision matches
cranelift-codegen in Wasmtime. The separate Dynamo benchmarks have their
own [attribution](NOTICE).

| Crate | Version | License | Repository |
|---|---|---|---|
| `allocator-api2` | `0.2.22` | `MIT OR Apache-2.0` | https://github.com/zakarumych/allocator-api2 |
| `anyhow` | `1.0.105` | `MIT OR Apache-2.0` | https://github.com/dtolnay/anyhow |
| `ar_archive_writer` | `0.5.5` | `Apache-2.0 WITH LLVM-exception` | https://github.com/rust-lang/ar_archive_writer |
| `arbitrary` | `1.5.0` | `MIT OR Apache-2.0` | https://github.com/rust-fuzz/arbitrary/ |
| `bumpalo` | `3.20.4` | `MIT OR Apache-2.0` | https://github.com/fitzgen/bumpalo |
| `cfg-if` | `1.0.5` | `MIT OR Apache-2.0` | https://github.com/rust-lang/cfg-if |
| `cranelift-assembler-x64` | `0.119.1` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-assembler-x64-meta` | `0.119.1` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-bforest` | `0.119.1` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-bitset` | `0.119.1` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-codegen` | `0.119.1` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-codegen-meta` | `0.119.1` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-codegen-shared` | `0.119.1` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-control` | `0.119.1` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-entity` | `0.119.1` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-frontend` | `0.119.1` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-isle` | `0.119.1` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime/tree/main/cranelift/isle |
| `cranelift-module` | `0.119.1` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-object` | `0.119.1` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-srcgen` | `0.119.1` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `crc32fast` | `1.5.6` | `MIT OR Apache-2.0` | https://github.com/srijs/rust-crc32fast |
| `equivalent` | `1.0.3` | `Apache-2.0 OR MIT` | https://github.com/indexmap-rs/equivalent |
| `fallible-iterator` | `0.3.0` | `MIT/Apache-2.0` | https://github.com/sfackler/rust-fallible-iterator |
| `foldhash` | `0.1.5` | `Zlib` | https://github.com/orlp/foldhash |
| `gimli` | `0.31.1` | `MIT OR Apache-2.0` | https://github.com/gimli-rs/gimli |
| `hashbrown` | `0.15.5` | `MIT OR Apache-2.0` | https://github.com/rust-lang/hashbrown |
| `hashbrown` | `0.17.2` | `MIT OR Apache-2.0` | https://github.com/rust-lang/hashbrown |
| `indexmap` | `2.15.0` | `Apache-2.0 OR MIT` | https://github.com/indexmap-rs/indexmap |
| `log` | `0.4.35` | `MIT OR Apache-2.0` | https://github.com/rust-lang/log |
| `memchr` | `2.8.4` | `Unlicense OR MIT` | https://github.com/BurntSushi/memchr |
| `object` | `0.36.7` | `Apache-2.0 OR MIT` | https://github.com/gimli-rs/object |
| `object` | `0.39.1` | `Apache-2.0 OR MIT` | https://github.com/gimli-rs/object |
| `proc-macro2` | `1.0.107` | `MIT OR Apache-2.0` | https://github.com/dtolnay/proc-macro2 |
| `quote` | `1.0.47` | `MIT OR Apache-2.0` | https://github.com/dtolnay/quote |
| `regalloc2` | `0.11.2` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/regalloc2 |
| `rustc-hash` | `2.1.5` | `Apache-2.0 OR MIT` | https://github.com/rust-lang/rustc-hash |
| `serde` | `1.0.230` | `MIT OR Apache-2.0` | https://github.com/serde-rs/serde |
| `serde_core` | `1.0.230` | `MIT OR Apache-2.0` | https://github.com/serde-rs/serde |
| `serde_derive` | `1.0.230` | `MIT OR Apache-2.0` | https://github.com/serde-rs/serde |
| `smallvec` | `1.16.7` | `MIT OR Apache-2.0` | https://github.com/smallvec/smallvec |
| `stable_deref_trait` | `1.2.1` | `MIT OR Apache-2.0` | https://github.com/storyyeller/stable_deref_trait |
| `syn` | `3.0.10` | `MIT OR Apache-2.0` | https://github.com/dtolnay/syn |
| `target-lexicon` | `0.13.6` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/target-lexicon |
| `unicode-ident` | `1.0.27` | `(MIT OR Apache-2.0) AND Unicode-3.0` | https://github.com/dtolnay/unicode-ident |
