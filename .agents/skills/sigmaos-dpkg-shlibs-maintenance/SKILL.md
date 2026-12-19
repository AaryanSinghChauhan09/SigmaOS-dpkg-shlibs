---
name: sigmaos-dpkg-shlibs-maintenance
description: "Maintain SigmaOS-dpkg-shlibs (shared_library_metadata): Inspects ELF objects, resolves shared-library paths, and parses symbol metadata"
---

# SigmaOS-dpkg-shlibs Maintenance & Parity Skill

Use this skill whenever modifying `SigmaOS-dpkg-shlibs` code, manifests, tests, or documentation.

## 1. Current Component Status (Observed)

- **Component:** `SigmaOS-dpkg-shlibs` · **Version:** `0.1.0` · **Category:** `shared_library_metadata` · **Maturity:** `stable`
- **Primary Language:** `Rust` · **Source Files:** 8 (3207 non-empty LOC) · **Dedicated Test Files:** 1
- **Rust Safety Guard (`#![forbid(unsafe_code)]`):** Yes
- **Provides:** `sigmaos-dpkg-shlibs`, `elf-format-inspection`, `symbol-file-processing`
- **Depends On:** `SigmaOS-dpkg-architecture`, `SigmaOS-dpkg`
- **Test Evidence:** cargo test: 26 tests green; clippy -D warnings clean; fmt clean; powers sigmaos-dpkg-gensymbols at 22/22 differential parity vs dpkg-gensymbols 1.22.6
- **Next Milestone:** expand object-analysis coverage for dpkg-shlibdeps (NEEDED resolution, shlibs file matching)

## 2. Source of Truth

- `COMPONENT.toml`: component contract (`provides`, `depends_on`), version, and maturity.
- `STATUS.md` & `wiki/`: current working status, connections, and dated roadmap.
- `tools-sigmaos.sh`: fleet interconnect hook.
- Key source files: `src/cppfilt.rs`, `src/elf.rs`, `src/lib.rs`, `src/main.rs`, `src/objdump.rs`, `src/paths.rs`, `src/symbol.rs`, `src/symbolfile.rs`

## 3. Domain Rules & Open-Source OS Parity (Package Management & Distro Parity)

- **Competitor Parity Benchmarks (Internal Reference Only):** Arch pacman/libalpm + AUR, Debian dpkg/apt/deb822, NixOS declarative manifests, Fedora dnf, openSUSE zypper, FreeBSD pkg.
- **SigmaOS Core Mandates:**
  - **No Demo & No Stub:** ship real, tested code; never leave `todo!()` or dummy outputs.
  - **SigmaOS Identity Only:** never leak upstream/external project names into shipped code, comments, or UI. Maintain `GPL-3.0-or-later`.
  - **SOLID, GRASP & Systems Discipline:** Single Responsibility, Interface Segregation, Separation of Mechanism & Policy, Fail-Fast, Secure Defaults, DRY/KISS/YAGNI.
  - **Git & Security Hygiene:** single `main` branch (feature branches only for isolated tests, merged after passing), zero hardcoded secrets, no stale tags/releases.
- **Domain-Specific Rules:**
  - Validate package names, versions, architectures, and archive paths; reject `/` or `..` path traversal and untrusted symlinks.
  - Never bypass cryptographic signature or checksum verification by default.
  - Use atomic temp-file + fsync + rename for package database and state mutations with RAII rollback on error.
  - Preserve `sigmaos-pm` dispatcher compatibility and fallback bridges across Arch/Debian/RHEL/SUSE/Nix/BSD.

## 4. Known Gaps & Competitor Parity Checklist

- [ ] Verify lockfile/manifest parsing, checksum validation, and failure-path tests.
- [ ] Maintain CLI flag parity (`--dry-run`, `--arch`, `--json`, `-h/--help`).
- [ ] Keep `COMPONENT.toml` `[contract]` `provides`/`depends_on` synced with `SigmaOS/COMPONENTS.toml`.

## 5. Mandatory Verification Gate

Run these checks before committing or marking any change done (never report a check as passing unless run on the final tree):

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo build
cargo test
```

When `[contract]` (`provides` or `depends_on`) changes, also run `make verify` in `SigmaOS`.
