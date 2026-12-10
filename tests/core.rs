use sigmaos_dpkg_shlibs::{elf, SymbolFile};
use std::io::Cursor;
use std::process::Command;

#[test]
fn elf_format_reads_class_endian_and_machine_from_header() {
    let path = std::env::temp_dir().join(format!("sigmaos-shlibs-elf-{}.bin", std::process::id()));
    let mut header = [0u8; 64];
    header[..4].copy_from_slice(b"\x7fELF");
    header[4] = 2; // 64-bit class
    header[5] = 1; // little-endian
    header[6] = 1; // current ELF version
    header[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86-64
    std::fs::write(&path, header).expect("write synthetic ELF header");

    assert!(elf::is_elf(path.to_str().unwrap()));
    assert_eq!(
        elf::get_format(path.to_str().unwrap()).as_deref(),
        Some("ELF:64:l:amd64:0")
    );

    std::fs::remove_file(path).expect("remove synthetic ELF file");
}

#[test]
fn symbol_file_parses_dependencies_and_renders_entries() {
    let input = b"libsample.so.1 libsample1 (>= 1.0)\n sample@Base 1.0\n";
    let mut symbols = SymbolFile::new(Some("amd64".into()), None);
    symbols.parse_boxed(Box::new(Cursor::new(input)), "fixture.symbols");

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
fn command_line_reports_elf_format() {
    let path = std::env::temp_dir().join(format!("sigmaos-shlibs-cli-{}.bin", std::process::id()));
    let mut header = [0u8; 64];
    header[..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    std::fs::write(&path, header).expect("write synthetic ELF header");

    let output = Command::new(env!("CARGO_BIN_EXE_sigmaos-dpkg-shlibs"))
        .arg("elf-format")
        .arg(&path)
        .output()
        .expect("run formatter command");
    assert!(output.status.success());
    assert_eq!(output.stdout, b"ELF:64:l:amd64:0\n");

    std::fs::remove_file(path).expect("remove synthetic ELF file");
}
