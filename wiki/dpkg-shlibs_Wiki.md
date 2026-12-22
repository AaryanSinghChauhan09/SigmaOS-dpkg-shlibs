# SigmaOS-dpkg-shlibs Component Wiki

Inspects ELF objects, resolves shared-library paths, and parses symbol metadata

## Overview

SigmaOS-dpkg-shlibs is a SigmaOS component. **Language:** rust · **Kind:** shared_library_metadata · **Category:** system

**Provides:** `sigmaos-dpkg-shlibs`, `elf-format-inspection`, `symbol-file-processing`

**Depends on:** `SigmaOS-dpkg-architecture` `SigmaOS-dpkg`

**License:** GPL-3.0-or-later · **Maturity:** stable

**Test evidence:** cargo test: 26 tests green; clippy -D warnings clean; fmt clean; powers sigmaos-dpkg-gensymbols at 22/22 differential parity vs dpkg-gensymbols 1.22.6; tests/build-deb.sh PASS

## Engineering principles

SigmaOS components follow fleet-wide rules: single responsibility,
fail-fast errors, secure defaults, SOLID/GRASP, DRY/KISS/YAGNI,
AAA + FIRST testing, SigmaOS identity only, GPL-3.0-or-later, and
`#![forbid(unsafe_code)]` outside kernel/driver modules.

## Development & verification

Run the build/test/lint gates before committing:

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

See `AGENTS.md` and `COMPONENT.toml` for the full contract and agent rules.

## Roadmap

**Next milestone:** expand object-analysis coverage for dpkg-shlibdeps (NEEDED resolution, shlibs file matching)

## See Also

- [Home](Home.md)
- [SigmaOS connector](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet registry and hub

---

*This page summarizes registry metadata; implementation details are established from the component repository's source, CI, and release evidence.*
