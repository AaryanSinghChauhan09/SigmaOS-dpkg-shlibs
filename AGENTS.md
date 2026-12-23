# SigmaOS-dpkg-shlibs

- Keep the library and command-line interface SigmaOS-native.
- Use GPL-3.0-or-later and forbid unsafe Rust.
- Keep component documentation in the GitHub Wiki; keep the README focused on usage.
- Run `cargo fmt --check`, `cargo check --all-targets`, `cargo test --all-targets`, and `cargo clippy --all-targets -- -D warnings` before committing.
- Keep `COMPONENT.toml`, `README.md`, `tools-sigmaos.sh`, and this file current.
- Keep `main` as the sole long-lived branch. Use feature branches only when a change needs tests.
- Do not commit credentials, generated build output, or machine-specific paths.

## Repository Skill

- Read `.agents/skills/sigmaos-dpkg-shlibs-maintenance/SKILL.md` before changing code, tests, manifests, or documentation.
- Also load `~/.agents/skills/sigmaos-universal-component-maintenance/SKILL.md` (universal rules for all SigmaOS repos).
- Also load `~/.agents/skills/sigmaos-engineering-principles-extended/SKILL.md` (domain-specific rules).
- Also load `.agents/skills/sigmaos-debian-mint-parity/SKILL.md`, `.agents/skills/sigmaos-testing-and-verification/SKILL.md`, and `.agents/skills/sigmaos-docs-wiki-and-security/SKILL.md`.
