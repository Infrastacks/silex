# Silex compiler development

Read [the specification](docs/SPEC.md) for the implemented language rules.
Use [the contributor guide](CONTRIBUTING.md) for build and test commands.

- Submit pull requests against `main` for review.
- Keep unsafe Rust out of all ten compiler crates.
- For changes to linear types, alias checks, memory spaces or capabilities,
  include rejection tests and request an independent soundness review.
- Give each compiler error a stable code and structured output under
  `--diag=json`. Update [the diagnostic list](docs/CLI_AND_DIAGNOSTICS.md).
- Test relevant targets on both the Cranelift and release backends.
  Disable compiler caches for CI and release checks.
- Follow [the security policy](SECURITY.md) for suspected vulnerabilities.
