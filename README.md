# SigmaOS-dpkg-shlibs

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

## See Also

- [SigmaOS component registry](https://github.com/AaryanSinghChauhan09/SigmaOS-meta/blob/main/COMPONENTS.toml)
- [SigmaOS-dpkg-architecture](https://github.com/AaryanSinghChauhan09/SigmaOS-dpkg-architecture)
- [SigmaOS-dpkg](https://github.com/AaryanSinghChauhan09/SigmaOS-dpkg)
