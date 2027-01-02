# SigmaOS-dpkg-shlibs

Inspects ELF objects, resolves shared-library paths, and parses symbol metadata

**Status:** Stable · rust · GPL-3.0-or-later

## Component Contract

- **Provides:** `sigmaos-dpkg-shlibs`, `elf-format-inspection`, `symbol-file-processing`
- **Depends on:** `SigmaOS-dpkg-architecture`, `SigmaOS-dpkg`
- **Test evidence:** `cargo test: 26 tests green; clippy -D warnings clean; fmt clean; powers sigmaos-dpkg-gensymbols at 22/22 differential parity vs dpkg-gensymbols 1.22.6; tests/build-deb.sh PASS`
- **Next milestone:** expand object-analysis coverage for dpkg-shlibdeps (NEEDED resolution, shlibs file matching)

## Modules

- `cppfilt`
- `deps`
- `elf`
- `objdump`
- `paths`
- `substvars`
- `symbol`
- `symbolfile`

## Overview

SigmaOS-dpkg-shlibs provides reusable shared-library inspection and symbol
metadata handling for SigmaOS packaging tools. The Rust library reads ELF
format details, searches library paths, parses symbol catalogs, compares
exports, and demangles C++ names through the installed `c++filt` utility.

## Build and verify

```sh
cargo build --all-targets
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
```

## Command line

```sh
tools-sigmaos.sh elf-format /usr/bin/env
tools-sigmaos.sh is-elf /usr/bin/env
tools-sigmaos.sh demangle _Z3foov
tools-sigmaos.sh library-paths
```

The `sigmaos-dpkg-shlibs` binary also runs directly with the same subcommands.
Use `--help` to list operations. Unsupported object formats produce a concise
error and a nonzero exit status.

## Library

The crate exposes `elf`, `objdump`, `paths`, `symbol`, `symbolfile`, and
`cppfilt` modules. SigmaOS packaging libraries can depend on the crate to share
architecture lookup, object metadata, and symbol comparison behavior.

The implementation forbids unsafe Rust and is licensed under
GPL-3.0-or-later. Detailed design and component plans are maintained in the
[GitHub Wiki](https://github.com/AaryanSinghChauhan09/SigmaOS-dpkg-shlibs/wiki).

## Packaging

`scripts/build-deb.sh` builds the binary with cargo and packs it as
`sigmaos-dpkg-shlibs_<ver>_<arch>.deb` via `dpkg-deb` for the SigmaOS Debian overlay
(`SigmaOS-pkgs-deb`, suite `trixie-sigmaos`). The binary
installs as `/usr/bin/sigmaos-dpkg-shlibs` — never the upstream archive name — so
it cannot collide with the corresponding Debian package.
`tests/build-deb.sh` verifies the package. Flags: `--debug`,
`--output=DIR`, `--version=VER` (default `0.1.0-1` from `Cargo.toml`).

## What's next

- Declared next milestone: expand object-analysis coverage for dpkg-shlibdeps (NEEDED resolution, shlibs file matching)
- Regression-watch: keep parity audits green, respond to fleet issues, and document behavior changes in `wiki/`.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS component registry](https://github.com/AaryanSinghChauhan09/SigmaOS-meta/blob/main/COMPONENTS.toml)
- [SigmaOS-dpkg-architecture](https://github.com/AaryanSinghChauhan09/SigmaOS-dpkg-architecture) — Resolves build, host, and target architecture names, GNU tuples, and multiarch paths
- [SigmaOS-dpkg](https://github.com/AaryanSinghChauhan09/SigmaOS-dpkg) — `dpkg`-compatible Debian package manager core for SigmaOS — `.deb` ar

## Links

- [Repository](https://github.com/AaryanSinghChauhan09/SigmaOS-dpkg-shlibs)
- [README](../README.md) · [AGENTS](../AGENTS.md) · [COMPONENT.toml](../COMPONENT.toml)
- [SigmaOS Fleet Registry](https://github.com/AaryanSinghChauhan09/SigmaOS)
- [SigmaOS Documentation](https://github.com/AaryanSinghChauhan09/SigmaOS/wiki)
