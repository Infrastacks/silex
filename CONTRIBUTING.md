# Contributing to Silex

Read the [Code of Conduct](CODE_OF_CONDUCT.md). Report vulnerabilities
privately as described in [SECURITY.md](SECURITY.md).

## License

Contributions use the same terms as the project (inbound = outbound),
`Apache-2.0 OR MIT`. By submitting a contribution you agree to license it
under both options. Recipients can choose the [Apache License](LICENSE-APACHE)
or the [MIT License](LICENSE-MIT). Preserve third-party notices and the
Apache-2.0 terms for the Dynamo ports listed in [NOTICE](NOTICE).

## Build and test

Install the [prerequisites](docs/GETTING_STARTED.md). Run the following
commands from the repository root. Fetch dependencies once before working offline.

```sh
cargo fetch --locked
export SILEX_CACHE_DIR=""
cargo clippy --offline --locked --all-targets -- -D warnings
cargo test --offline --locked --all-targets
cargo build --offline --locked --release -p silexc
target/release/silexc fmt --check benchmarks/systems benchmarks/wasi benchmarks/wasi_fs benchmarks/wasi_fs_relay benchmarks/dynamo-confidential/silex crates/silexc/core
```

Keep `#![forbid(unsafe_code)]` in each compiler crate. Add a regression test
for each fix. For language changes, test accepted and rejected programs and
update the specification. Open a pull request against `main` with the reason
for the change, the test results and any platform limits.
