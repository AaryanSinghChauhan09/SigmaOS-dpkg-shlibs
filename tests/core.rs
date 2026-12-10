use sigmaos_dpkg_shlibs::{elf, symbol, SymbolFile};
use std::io::Cursor;
use std::process::Command;

// ── helper: build a minimal synthetic ELF header ──────────────────────

fn synthetic_elf(bits: u8, endian: u8, machine: u16, flags: u32) -> Vec<u8> {
    let mut h = vec![0u8; 64];
    h[..4].copy_from_slice(b"\x7fELF");
    h[4] = bits; // EI_CLASS  1=32 2=64
    h[5] = endian; // EI_DATA   1=LE 2=BE
    h[6] = 1; // EI_VERSION current
    if endian == 1 {
        h[18..20].copy_from_slice(&machine.to_le_bytes());
        h[36..40].copy_from_slice(&flags.to_le_bytes());
    } else {
        h[18..20].copy_from_slice(&machine.to_be_bytes());
        h[36..40].copy_from_slice(&flags.to_be_bytes());
    }
    h
}

fn write_elf(tag: &str, bits: u8, endian: u8, machine: u16, flags: u32) -> std::path::PathBuf {
    let path =
        std::env::temp_dir().join(format!("sigmaos-shlibs-{}-{}.bin", tag, std::process::id()));
    std::fs::write(&path, synthetic_elf(bits, endian, machine, flags)).unwrap();
    path
}

// ── ELF header tests ───────────────────────────────────────────────────

#[test]
fn elf_format_reads_class_endian_and_machine_from_header() {
    // Arrange: 64-bit LE x86-64
    let path = write_elf("x86_64", 2, 1, 62, 0);
    // Act + Assert
    assert!(elf::is_elf(path.to_str().unwrap()));
    assert_eq!(
        elf::get_format(path.to_str().unwrap()).as_deref(),
        Some("ELF:64:l:amd64:0")
    );
    std::fs::remove_file(path).unwrap();
}

#[test]
fn elf_format_32bit_be_arm() {
    // Arrange: 32-bit BE ARM (EM_ARM = 40)
    let path = write_elf("arm32be", 1, 2, 40, 0);
    // Act + Assert
    assert_eq!(
        elf::get_format(path.to_str().unwrap()).as_deref(),
        Some("ELF:32:b:arm:0")
    );
    std::fs::remove_file(path).unwrap();
}

#[test]
fn elf_format_64bit_le_aarch64() {
    // Arrange: 64-bit LE AArch64 (EM_AARCH64 = 183)
    let path = write_elf("aarch64", 2, 1, 183, 0);
    // Act + Assert
    assert_eq!(
        elf::get_format(path.to_str().unwrap()).as_deref(),
        Some("ELF:64:l:arm64:0")
    );
    std::fs::remove_file(path).unwrap();
}

#[test]
fn elf_format_32bit_le_i386() {
    // Arrange: 32-bit LE i386 (EM_386 = 3)
    let path = write_elf("i386", 1, 1, 3, 0);
    // Act + Assert
    assert_eq!(
        elf::get_format(path.to_str().unwrap()).as_deref(),
        Some("ELF:32:l:i386:0")
    );
    std::fs::remove_file(path).unwrap();
}

#[test]
fn elf_is_elf_rejects_non_elf() {
    // Arrange: plain text file
    let path =
        std::env::temp_dir().join(format!("sigmaos-shlibs-notelf-{}.bin", std::process::id()));
    std::fs::write(&path, b"#!/bin/sh\necho hello\n").unwrap();
    // Act + Assert
    assert!(!elf::is_elf(path.to_str().unwrap()));
    assert!(elf::get_format(path.to_str().unwrap()).is_none());
    std::fs::remove_file(path).unwrap();
}

#[test]
fn elf_format_riscv_float_abi_flags() {
    // Arrange: 64-bit LE RISC-V (EM_RISCV=243), EF_RISCV_FLOAT_ABI_HARD=0x4
    let path = write_elf("riscv64", 2, 1, 243, 0x4);
    // Act
    let fmt = elf::get_format(path.to_str().unwrap());
    // Assert: format should include riscv64 ABI info
    assert!(fmt.is_some(), "expected format for riscv64 ELF");
    let s = fmt.unwrap();
    assert!(s.starts_with("ELF:64:l:"), "unexpected format: {s}");
    std::fs::remove_file(path).unwrap();
}

// ── Symbol / SymbolFile tests ──────────────────────────────────────────

#[test]
fn symbol_file_parses_dependencies_and_renders_entries() {
    // Arrange
    let input = b"libsample.so.1 libsample1 (>= 1.0)\n sample@Base 1.0\n";
    // Act
    let mut symbols = SymbolFile::new(Some("amd64".into()), None);
    symbols.parse_boxed(Box::new(Cursor::new(input)), "fixture.symbols");
    // Assert
    assert!(symbols.has_object("libsample.so.1"));
    assert_eq!(
        symbols.dependencies("libsample.so.1"),
        ["libsample1 (>= 1.0)"]
    );
    assert!(symbols
        .output(false, false, false, None)
        .contains("sample@Base 1.0"));
}

#[test]
fn symbol_file_multiple_deps_and_symbols() {
    // Arrange: two dep templates + two symbols
    let input = b"libfoo.so.2 libfoo2 (>= 2.0)\n| libfoo2-compat\n foo_init@Base 2.0\n foo_deinit@Base 2.1 0\n";
    // Act
    let mut sf = SymbolFile::new(Some("amd64".into()), None);
    sf.parse_boxed(Box::new(Cursor::new(input)), "test.symbols");
    // Assert
    let deps = sf.dependencies("libfoo.so.2");
    assert_eq!(deps.len(), 2);
    assert_eq!(deps[0], "libfoo2 (>= 2.0)");
    assert_eq!(deps[1], "libfoo2-compat");
    let syms = sf.symbols(Some("libfoo.so.2"));
    assert_eq!(syms.len(), 2);
}

#[test]
fn symbol_file_arch_specific_symbol_filtered() {
    // Arrange: symbol with arch tag for arm64 — should not appear on amd64
    let input = b"libarch.so.1 libarch1\n (arch=arm64)only_arm@Base 1.0\n noarch@Base 1.0\n";
    // Act
    let mut sf = SymbolFile::new(Some("amd64".into()), None);
    sf.parse_boxed(Box::new(Cursor::new(input)), "arch.symbols");
    let rendered = sf.output(false, false, false, None);
    // Assert: arch-specific symbol absent on amd64
    assert!(
        !rendered.contains("only_arm@Base"),
        "arm64-specific sym appeared on amd64"
    );
    assert!(rendered.contains("noarch@Base"));
}

#[test]
fn symbol_file_template_mode_includes_tags() {
    // Arrange
    let input = b"libtagged.so.1 libtagged1\n (optional)maybe@Base 1.0\n";
    // Act
    let mut sf = SymbolFile::new(Some("amd64".into()), None);
    sf.parse_boxed(Box::new(Cursor::new(input)), "tagged.symbols");
    let tmpl = sf.output(true, false, false, None);
    // Assert: template mode preserves the tag in output
    assert!(
        tmpl.contains("optional"),
        "template mode should preserve optional tag"
    );
}

#[test]
fn symbol_file_deprecated_excluded_by_default() {
    // Arrange: a symbol marked #MISSING (deprecated)
    let input = b"libdep.so.1 libdep1\n#MISSING: 1.1# gone@Base 1.0\n present@Base 1.0\n";
    // Act
    let mut sf = SymbolFile::new(Some("amd64".into()), None);
    sf.parse_boxed(Box::new(Cursor::new(input)), "dep.symbols");
    let rendered = sf.output(false, false, false, None);
    // Assert: deprecated symbol absent when with_deprecated=false
    assert!(
        !rendered.contains("gone@Base"),
        "deprecated symbol should be excluded"
    );
    assert!(rendered.contains("present@Base"));
}

#[test]
fn symbol_file_deprecated_included_when_requested() {
    // Arrange
    let input = b"libdep.so.1 libdep1\n#MISSING: 1.1# gone@Base 1.0\n present@Base 1.0\n";
    // Act
    let mut sf = SymbolFile::new(Some("amd64".into()), None);
    sf.parse_boxed(Box::new(Cursor::new(input)), "dep.symbols");
    let rendered = sf.output(false, true, false, None);
    // Assert: deprecated symbol present when with_deprecated=true
    assert!(rendered.contains("gone@Base"));
}

#[test]
fn symbol_file_empty_input_is_empty() {
    // Arrange
    let input = b"";
    // Act
    let mut sf = SymbolFile::new(Some("amd64".into()), None);
    sf.parse_boxed(Box::new(Cursor::new(input)), "empty.symbols");
    // Assert
    assert!(sf.is_empty());
    assert_eq!(sf.output(false, false, false, None), "");
}

#[test]
fn symbol_file_metafield_roundtrip() {
    // Arrange: a meta-field (* Build-Depends-Package: ...)
    let input = b"libmeta.so.1 libmeta1\n* Build-Depends-Package: libmeta-dev\n meta@Base 1.0\n";
    // Act
    let mut sf = SymbolFile::new(Some("amd64".into()), None);
    sf.parse_boxed(Box::new(Cursor::new(input)), "meta.symbols");
    // Assert: field stored
    assert_eq!(
        sf.field("libmeta.so.1", "Build-Depends-Package").as_deref(),
        Some("libmeta-dev")
    );
    // And rendered
    let out = sf.output(true, false, false, None);
    assert!(out.contains("Build-Depends-Package: libmeta-dev"));
}

// ── Symbol type / tag tests ────────────────────────────────────────────

#[test]
fn symbol_new_has_no_tags() {
    // Arrange + Act
    let s = symbol::Symbol::new();
    // Assert
    assert!(!s.borrow().has_tags());
    assert!(!s.borrow().is_pattern());
    assert!(!s.borrow().is_optional());
}

#[test]
fn symbol_add_and_has_tag() {
    // Arrange
    let s = symbol::Symbol::new();
    // Act
    symbol::add_tag(&s, "optional", None);
    // Assert
    assert!(symbol::has_tag(&s, "optional"));
    assert!(!symbol::has_tag(&s, "arch"));
    assert!(s.borrow().is_optional());
}

#[test]
fn symbol_parse_symbolspec_basic() {
    // Arrange
    let s = symbol::Symbol::new();
    // Act
    let ok = s.borrow_mut().parse_symbolspec("foo@Base 1.0", None);
    // Assert
    assert!(ok);
    assert_eq!(symbol::get_symbolname(&s), "foo@Base");
    assert_eq!(symbol::get_minver(&s).as_deref(), Some("1.0"));
    assert_eq!(symbol::get_dep_id(&s), "0");
}

#[test]
fn symbol_parse_symbolspec_with_dep_id() {
    // Arrange
    let s = symbol::Symbol::new();
    // Act
    let ok = s.borrow_mut().parse_symbolspec("bar@Base 2.1 1", None);
    // Assert
    assert!(ok);
    assert_eq!(symbol::get_symbolname(&s), "bar@Base");
    assert_eq!(symbol::get_minver(&s).as_deref(), Some("2.1"));
    assert_eq!(symbol::get_dep_id(&s), "1");
}

#[test]
fn symbol_clone_deep_preserves_fields() {
    // Arrange
    let s = symbol::Symbol::new();
    s.borrow_mut().parse_symbolspec("orig@Base 1.0", None);
    symbol::add_tag(&s, "optional", None);
    // Act
    let clone = s.borrow().clone_deep(Some("new@Base".into()));
    // Assert: new name, same tags/minver
    assert_eq!(symbol::get_symbolname(&clone), "new@Base");
    assert!(symbol::has_tag(&clone, "optional"));
    assert_eq!(symbol::get_minver(&clone), symbol::get_minver(&s));
}

#[test]
fn symbol_mark_found_clears_deprecated() {
    // Arrange: deprecated symbol
    let s = symbol::Symbol::new();
    s.borrow_mut().parse_symbolspec("gone@Base 1.0", None);
    symbol::set_deprecated(&s, Some("1.1".into()));
    assert!(symbol::get_deprecated(&s).is_some());
    // Act: mark found at current version
    symbol::mark_found(&s, "1.2", "amd64");
    // Assert: deprecated cleared, minver updated
    assert!(symbol::get_deprecated(&s).is_none());
}

#[test]
fn symbol_mark_not_found_sets_deprecated_on_newer_version() {
    // Arrange
    let s = symbol::Symbol::new();
    s.borrow_mut().parse_symbolspec("leaving@Base 1.0", None);
    // Act: library at 2.0 doesn't have this symbol
    symbol::mark_not_found(&s, "2.0", "amd64");
    // Assert: symbol deprecated at 2.0
    assert_eq!(
        symbol::get_deprecated(&s).as_deref(),
        Some("2.0"),
        "symbol should be deprecated at 2.0"
    );
}

// ── CLI tests ──────────────────────────────────────────────────────────

#[test]
fn command_line_reports_elf_format() {
    // Arrange
    let path = write_elf("cli64", 2, 1, 62, 0);
    // Act
    let output = Command::new(env!("CARGO_BIN_EXE_sigmaos-dpkg-shlibs"))
        .arg("elf-format")
        .arg(&path)
        .output()
        .unwrap();
    // Assert
    assert!(output.status.success());
    assert_eq!(output.stdout, b"ELF:64:l:amd64:0\n");
    std::fs::remove_file(path).unwrap();
}

#[test]
fn command_line_is_elf_true() {
    // Arrange
    let path = write_elf("iselfcli", 2, 1, 62, 0);
    // Act
    let output = Command::new(env!("CARGO_BIN_EXE_sigmaos-dpkg-shlibs"))
        .arg("is-elf")
        .arg(&path)
        .output()
        .unwrap();
    // Assert
    assert!(output.status.success());
    assert_eq!(output.stdout, b"true\n");
    std::fs::remove_file(path).unwrap();
}

#[test]
fn command_line_is_elf_false_for_non_elf() {
    // Arrange
    let path =
        std::env::temp_dir().join(format!("sigmaos-shlibs-notelf-cli-{}", std::process::id()));
    std::fs::write(&path, b"not an elf").unwrap();
    // Act
    let output = Command::new(env!("CARGO_BIN_EXE_sigmaos-dpkg-shlibs"))
        .arg("is-elf")
        .arg(&path)
        .output()
        .unwrap();
    // Assert
    assert!(output.status.success());
    assert_eq!(output.stdout, b"false\n");
    std::fs::remove_file(path).unwrap();
}

#[test]
fn command_line_library_paths_exits_zero() {
    // Arrange (no args beyond subcommand)
    // Act
    let output = Command::new(env!("CARGO_BIN_EXE_sigmaos-dpkg-shlibs"))
        .arg("library-paths")
        .output()
        .unwrap();
    // Assert
    assert!(output.status.success());
    // Should emit at least one library path (e.g. /usr/lib)
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.is_empty(),
        "library-paths should return at least one path"
    );
}

#[test]
fn command_line_unknown_subcommand_exits_nonzero() {
    // Arrange
    // Act
    let output = Command::new(env!("CARGO_BIN_EXE_sigmaos-dpkg-shlibs"))
        .arg("frobnicate")
        .output()
        .unwrap();
    // Assert
    assert!(!output.status.success());
}
