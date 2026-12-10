//! Port of `Dpkg::Shlibs::Objdump::{get_format,is_elf}` — ELF header
//! parsing producing the `ELF:bits:endian:mach:flags` ABI string.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::{Mutex, OnceLock};

use crate::{set_errno, syserr};

// ELF Class.
const ELF_BITS_32: u8 = 1;
const ELF_BITS_64: u8 = 2;

// ELF Data encoding.
const ELF_ORDER_2LSB: u8 = 1;
const ELF_ORDER_2MSB: u8 = 2;

// ELF Machine (subset mirrored from Objdump.pm; unmapped IDs print raw).
const EM_NONE: u16 = 0;
const EM_SPARC: u16 = 2;
const EM_386: u16 = 3;
const EM_68K: u16 = 4;
const EM_MIPS: u16 = 8;
const EM_SPARC64_OLD: u16 = 11;
const EM_PARISC: u16 = 15;
const EM_SPARC32PLUS: u16 = 18;
const EM_PPC: u16 = 20;
const EM_PPC64: u16 = 21;
const EM_S390: u16 = 22;
const EM_ARM: u16 = 40;
const EM_ALPHA_OLD: u16 = 41;
const EM_SH: u16 = 42;
const EM_SPARC64: u16 = 43;
const EM_IA64: u16 = 50;
const EM_X86_64: u16 = 62;
const EM_OR1K: u16 = 92;
const EM_AARCH64: u16 = 183;
const EM_ARCV2: u16 = 195;
const EM_RISCV: u16 = 243;
const EM_LOONGARCH: u16 = 258;
const EM_OR1K_OLD: u16 = 0x8472;
const EM_ALPHA: u16 = 0x9026;
const EM_S390_OLD: u16 = 0xa390;
const EM_NIOS32: u16 = 0xfebb;

// ELF Flags (ABI-relevant masks).
const EF_IA64_ABI64: u32 = 0x0000_0010;
const EF_LOONGARCH_ABI_MASK: u32 = 0x0000_0007;
const EF_MIPS_ABI2: u32 = 0x0000_0020;
const EF_MIPS_ABI_MASK: u32 = 0x0000_f000;
const EF_OR1K_NODELAY: u32 = 0x0000_0001;
const EF_PPC64_ABI64: u32 = 0x0000_0003;
const EF_RISCV_FLOAT_ABI_MASK: u32 = 0x0000_0006;
const EF_RISCV_RVE: u32 = 0x0000_0008;

fn mach_name(mach: u16) -> String {
    let name = match mach {
        EM_NONE => "none",
        EM_386 => "i386",
        EM_68K => "m68k",
        EM_AARCH64 => "arm64",
        EM_ALPHA => "alpha",
        EM_ARCV2 => "arcv2",
        EM_ARM => "arm",
        EM_IA64 => "ia64",
        EM_LOONGARCH => "loong",
        EM_MIPS => "mips",
        EM_NIOS32 => "nios2",
        EM_OR1K => "or1k",
        EM_PARISC => "hppa",
        EM_PPC => "ppc",
        EM_PPC64 => "ppc64",
        EM_RISCV => "riscv",
        EM_S390 => "s390",
        EM_SH => "sh",
        EM_SPARC => "sparc",
        EM_SPARC64 => "sparc64",
        EM_X86_64 => "amd64",
        _ => return mach.to_string(),
    };
    name.to_string()
}

fn mach_canonical(mach: u16) -> u16 {
    match mach {
        EM_ALPHA_OLD => EM_ALPHA,
        EM_OR1K_OLD => EM_OR1K,
        EM_S390_OLD => EM_S390,
        EM_SPARC32PLUS => EM_SPARC,
        EM_SPARC64_OLD => EM_SPARC64,
        _ => mach,
    }
}

fn flags_mask(mach: u16) -> u32 {
    match mach {
        EM_IA64 => EF_IA64_ABI64,
        EM_LOONGARCH => EF_LOONGARCH_ABI_MASK,
        EM_MIPS => EF_MIPS_ABI_MASK | EF_MIPS_ABI2,
        EM_OR1K => EF_OR1K_NODELAY,
        EM_PPC64 => EF_PPC64_ABI64,
        EM_RISCV => EF_RISCV_FLOAT_ABI_MASK | EF_RISCV_RVE,
        _ => 0,
    }
}

fn format_cache() -> &'static Mutex<HashMap<String, Option<String>>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Option<String>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn read_u16(b: &[u8], le: bool) -> u16 {
    if le {
        u16::from_le_bytes([b[0], b[1]])
    } else {
        u16::from_be_bytes([b[0], b[1]])
    }
}

fn read_u32(b: &[u8], le: bool) -> u32 {
    if le {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    }
}

/// `Dpkg::Shlibs::Objdump::get_format($file)` — `Some("ELF:..")` or
/// `None` for non-ELF/short files. Dies (syserr) on unreadable files.
pub fn get_format(file: &str) -> Option<String> {
    {
        let cache = format_cache().lock().unwrap();
        if let Some(v) = cache.get(file) {
            return v.clone();
        }
    }
    let result = compute_format(file);
    format_cache()
        .lock()
        .unwrap()
        .insert(file.to_string(), result.clone());
    result
}

fn compute_format(file: &str) -> Option<String> {
    let mut fh = match File::open(file) {
        Ok(f) => f,
        Err(e) => {
            set_errno(&e);
            syserr(&format!("cannot read {file}"));
        }
    };
    let mut header = [0u8; 64];
    let rc = match fh.read(&mut header) {
        Ok(n) => n,
        Err(e) => {
            set_errno(&e);
            syserr(&format!("cannot read {file}"));
        }
    };
    if rc != 64 {
        return None;
    }

    // unpack 'a4C5' — magic + class/data/version/osabi/abiversion.
    let magic = &header[0..4];
    if magic != b"\x7fELF" {
        return None;
    }
    let bits = header[4];
    let endian = header[5];
    let vertype = header[6];
    if vertype != 1 {
        // EV_CURRENT
        return None;
    }
    let _ = header[7]; // osabi
    let _ = header[8]; // abiversion

    let abi_bits = match bits {
        ELF_BITS_32 => 32u8,
        ELF_BITS_64 => 64u8,
        _ => return None,
    };
    let (abi_endian, endian_le) = match endian {
        ELF_ORDER_2LSB => ("l", true),
        ELF_ORDER_2MSB => ("b", false),
        _ => return None,
    };
    let le = endian_le;

    // x16(S2Lx[word3]L): type@16, machine@18, version@20, skip 3 words,
    // flags@20+3*wordsize... precisely: after version comes
    // entry/phoff/shoff (3 machine words) then flags (u32).
    let word: usize = if abi_bits == 32 { 4 } else { 8 };
    let type_off = 16;
    let mach_off = 18;
    let ver_off = 20;
    let flags_off = ver_off + 4 + 3 * word;

    let _etype = read_u16(&header[type_off..], le);
    let mach_raw = read_u16(&header[mach_off..], le);
    let _version = read_u32(&header[ver_off..], le);
    let flags_raw = read_u32(&header[flags_off..], le);

    let mach = mach_canonical(mach_raw);
    let abi_mach = mach_name(mach);
    let flags = flags_raw & flags_mask(mach);

    Some(format!(
        "ELF:{}:{}:{}:{}",
        abi_bits, abi_endian, abi_mach, flags
    ))
}

/// `Dpkg::Shlibs::Objdump::is_elf($file)` — true when the first four
/// bytes are `\x7fELF`. Dies (syserr) on unreadable files.
pub fn is_elf(file: &str) -> bool {
    let mut fh = match File::open(file) {
        Ok(f) => f,
        Err(e) => {
            set_errno(&e);
            syserr(&format!("cannot read {file}"));
        }
    };
    let mut header = [0u8; 4];
    let rc = match fh.read(&mut header) {
        Ok(n) => n,
        Err(e) => {
            set_errno(&e);
            syserr(&format!("cannot read {file}"));
        }
    };
    let _ = fh.seek(SeekFrom::Start(0));
    rc == 4 && header == *b"\x7fELF"
}
