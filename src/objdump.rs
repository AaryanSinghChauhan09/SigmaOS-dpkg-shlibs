//! Port of `Dpkg::Shlibs::Objdump` and `Dpkg::Shlibs::Objdump::Object` —
//! wraps `objdump -w -f -p -T -R` to extract dynamic symbols, NEEDED
//! entries, SONAME, RPATH/RUNPATH and ELF flags.

use std::collections::{HashMap, HashSet};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use regex::Regex;

use crate::elf::get_format;
use crate::{set_errno, warning};
use sigmaos_dpkg_architecture as arch;

/// `find_command($cmd)` — PATH search honoring `-x` semantics.
pub fn find_command(cmd: &str) -> Option<String> {
    if cmd.is_empty() {
        return None;
    }
    if cmd.contains('/') {
        return is_executable(cmd).then(|| cmd.to_string());
    }
    let path = std::env::var("PATH").unwrap_or_default();
    for dir in path.split(':') {
        let cand = format!("{dir}/{cmd}");
        if is_executable(&cand) {
            return Some(cand);
        }
    }
    None
}

#[cfg(unix)]
fn is_executable(p: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(p: &str) -> bool {
    std::path::Path::new(p).exists()
}

/// `canonpath($file)` — File::Spec canonpath plus Dpkg::Path's `..`
/// resolution against the filesystem (symlink-aware).
pub fn canonpath(path: &str) -> String {
    // File::Spec::Unix::canonpath collapses // and /./ but keeps ..
    let mut parts: Vec<&str> = Vec::new();
    let absolute = path.starts_with('/');
    for comp in path.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                if let Some(last) = parts.last() {
                    if *last != ".." {
                        // parent exists and is not a symlink -> pop
                        let parent = build_path(absolute, &parts[..parts.len() - 1]);
                        if !is_symlink(&parent) {
                            parts.pop();
                            continue;
                        }
                    }
                }
                if absolute && parts.is_empty() {
                    // root has no parent
                } else {
                    parts.push("..");
                }
            }
            c => parts.push(c),
        }
    }
    let joined = parts.join("/");
    if absolute {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".to_string()
    } else {
        joined
    }
}

fn build_path(absolute: bool, parts: &[&str]) -> String {
    let j = parts.join("/");
    if absolute {
        format!("/{j}")
    } else {
        j
    }
}

fn is_symlink(p: &str) -> bool {
    std::fs::symlink_metadata(p)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

/// One dynamic symbol row parsed from `objdump -T`.
#[derive(Debug, Clone)]
pub struct DynSymbol {
    pub name: String,
    pub version: String,
    pub section: String,
    pub dynamic: bool,
    pub debug: bool,
    pub sym_type: String,
    pub weak: bool,
    pub local: bool,
    pub global: bool,
    pub visibility: String,
    pub hidden: bool,
    pub defined: bool,
    pub objid: String,
    pub soname: String,
}

/// `Dpkg::Shlibs::Objdump::Object` — parsed view of one object file.
#[derive(Debug, Clone)]
pub struct Object {
    pub file: String,
    pub id: String,
    pub hash: String,
    pub gnu_hash: String,
    pub interp: bool,
    pub soname: String,
    pub needed: Vec<String>,
    pub rpath: Vec<String>,
    pub dynsyms: HashMap<String, DynSymbol>,
    pub flags: HashSet<String>,
    pub dynrelocs: HashMap<String, String>,
    pub exec_abi: Option<String>,
    pub format: String,
}

impl Object {
    pub fn new() -> Self {
        Self {
            file: String::new(),
            id: String::new(),
            hash: String::new(),
            gnu_hash: String::new(),
            interp: false,
            soname: String::new(),
            needed: Vec::new(),
            rpath: Vec::new(),
            dynsyms: HashMap::new(),
            flags: HashSet::new(),
            dynrelocs: HashMap::new(),
            exec_abi: None,
            format: String::new(),
        }
    }

    /// `Object->new($file)` — analyze immediately when `$file` given.
    pub fn from_file(file: &str) -> Self {
        let mut o = Self::new();
        o.analyze(file);
        o
    }

    /// `analyze($file)` — re-parse; empty file is a no-op like perl.
    pub fn analyze(&mut self, file: &str) {
        if file.is_empty() {
            return;
        }
        *self = Self::new();
        self.file = file.to_string();
        self.exec_abi = get_format(file);
        if self.exec_abi.is_none() {
            warning(&format!("unknown executable format in file '{file}'"));
            return;
        }
        let objdump = select_objdump();
        let output = Command::new(&objdump)
            .args(["-w", "-f", "-p", "-T", "-R", file])
            .env("LC_ALL", "C")
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .output();
        match output {
            Ok(out) => {
                let text = String::from_utf8_lossy(&out.stdout);
                self.parse_objdump_output(&text);
            }
            Err(e) => {
                set_errno(&e);
                crate::syserr(&format!("cannot fork for {objdump}"));
            }
        }
    }

    fn parse_objdump_output(&mut self, text: &str) -> bool {
        #[derive(PartialEq)]
        enum Section {
            None,
            Dynsym,
            Dynreloc,
            Dyninfo,
            Program,
            Verdef,
            Verref,
        }
        let mut section = Section::None;
        let mut lines = text.lines().peekable();
        while let Some(raw) = lines.next() {
            let line = raw.trim_end();
            if line.is_empty() {
                continue;
            }
            if line == "DYNAMIC SYMBOL TABLE:" {
                section = Section::Dynsym;
                continue;
            } else if line.starts_with("DYNAMIC RELOCATION RECORDS") {
                section = Section::Dynreloc;
                let _ = lines.next(); // skip header
                continue;
            } else if line == "Dynamic Section:" {
                section = Section::Dyninfo;
                continue;
            } else if line == "Program Header:" {
                section = Section::Program;
                continue;
            } else if line == "Version definitions:" {
                section = Section::Verdef;
                continue;
            } else if line == "Version References:" {
                section = Section::Verref;
                continue;
            }

            match section {
                Section::Dynsym => self.parse_dynamic_symbol(line),
                Section::Dynreloc => {
                    if let Some(c) = dynreloc_re().captures(line) {
                        self.dynrelocs.insert(c[2].to_string(), c[1].to_string());
                    } else {
                        warning(&format!("couldn't parse dynamic relocation record: {line}"));
                    }
                }
                Section::Dyninfo => {
                    if let Some(c) = needed_re().captures(line) {
                        self.needed.push(c[1].to_string());
                    } else if let Some(c) = soname_re().captures(line) {
                        self.soname = c[1].to_string();
                    } else if let Some(c) = hash_re().captures(line) {
                        self.hash = c[1].to_string();
                    } else if let Some(c) = gnuhash_re().captures(line) {
                        self.gnu_hash = c[1].to_string();
                    } else if let Some(c) = runpath_re().captures(line) {
                        self.rpath = perl_split_colon(&c[1]);
                    } else if let Some(c) = rpath_re().captures(line) {
                        if self.rpath.is_empty() {
                            self.rpath = perl_split_colon(&c[1]);
                        }
                    }
                }
                Section::Program => {
                    if line.trim_start().starts_with("INTERP") {
                        // ^\s*INTERP\s+
                        let t = line.trim_start();
                        if t.starts_with("INTERP")
                            && t["INTERP".len()..].starts_with(char::is_whitespace)
                        {
                            self.interp = true;
                        }
                    }
                }
                Section::None => {
                    if let Some(c) = fileformat_re().captures(line) {
                        self.format = c[1].to_string();
                    } else if archflags_re().is_match(line) {
                        // Parse 2 lines of "-f"
                        // architecture: i386, flags 0x00000112:
                        // EXEC_P, HAS_SYMS, D_PAGED
                        // start address 0x08049b50
                        if let Some(next) = lines.next() {
                            // split(/,\s*/)
                            for f in next.split(',') {
                                self.flags.insert(f.trim_start().to_string());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        self.apply_relocations();
        !matches!(section, Section::None)
    }

    fn parse_dynamic_symbol(&mut self, line: &str) {
        if let Some(c) = dynsym_re().captures(line) {
            let flags = c.get(1).map(|m| m.as_str()).unwrap_or("");
            let sect = c.get(2).map(|m| m.as_str()).unwrap_or("");
            let mut ver = c.get(3).map(|m| m.as_str());
            let mut vis = c.get(4).map(|m| m.as_str());
            let name = c.get(5).map(|m| m.as_str()).unwrap_or("").to_string();

            // Special case: version slot actually holds a visibility attr.
            if let Some(v) = ver {
                if vis_re().is_match(v) {
                    vis = Some(v);
                    ver = Some("");
                }
            }
            let mut vis = vis.unwrap_or("").to_string();
            if vis.starts_with('.') {
                vis = vis[1..].to_string();
            }
            let mut version = ver.unwrap_or("").to_string();
            let mut hidden = false;
            if version.starts_with('(') && version.ends_with(')') && version.len() > 2 {
                version = version[1..version.len() - 1].to_string();
                hidden = true;
            }
            let fbytes = flags.as_bytes();
            let sym = DynSymbol {
                name,
                version,
                section: sect.to_string(),
                dynamic: fbytes.get(5) == Some(&b'D'),
                debug: fbytes.get(5) == Some(&b'd'),
                sym_type: fbytes
                    .get(6)
                    .map(|b| (*b as char).to_string())
                    .unwrap_or_default(),
                weak: fbytes.get(1) == Some(&b'w'),
                local: fbytes.first() == Some(&b'l'),
                global: fbytes.first() == Some(&b'g'),
                visibility: vis,
                hidden,
                defined: sect != "*UND*",
                objid: String::new(),
                soname: String::new(),
            };
            self.add_dynamic_symbol(sym);
        } else if bare_dynsym_re().is_match(line) {
            // Same start but no version and no symbol — ignore.
        } else if reg_g_re().is_match(line) {
            // s390-specific REG_Gn lines — ignore.
        } else {
            warning(&format!("couldn't parse dynamic symbol definition: {line}"));
        }
    }

    fn apply_relocations(&mut self) {
        let names: Vec<String> = self.dynsyms.keys().cloned().collect();
        for key in names {
            let is_defined = self.dynsyms[&key].defined;
            if !is_defined {
                continue;
            }
            let (name, version) = {
                let s = &self.dynsyms[&key];
                (s.name.clone(), s.version.clone())
            };
            let mut relocs = Vec::new();
            if !version.is_empty() {
                relocs.push(format!("{name}@@{version}"));
            }
            relocs.push(name);
            for reloc in relocs {
                match self.dynrelocs.get(&reloc) {
                    Some(t) if copy_re().is_match(t) => {
                        if let Some(s) = self.dynsyms.get_mut(&key) {
                            s.defined = false;
                        }
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    fn add_dynamic_symbol(&mut self, mut symbol: DynSymbol) {
        symbol.objid = self.get_id().to_string();
        symbol.soname = self.get_id().to_string();
        if self.soname.is_empty() {
            // s{^.*/}{} — strip directory part
            if let Some(pos) = symbol.soname.rfind('/') {
                symbol.soname = symbol.soname[pos + 1..].to_string();
            }
        }
        let key = if !symbol.version.is_empty() {
            format!("{}@{}", symbol.name, symbol.version)
        } else {
            format!("{}@Base", symbol.name)
        };
        self.dynsyms.insert(key, symbol);
    }

    /// `get_id` — SONAME or file path.
    pub fn get_id(&self) -> &str {
        if !self.soname.is_empty() {
            &self.soname
        } else {
            &self.file
        }
    }

    /// `get_symbol($name)` — exact key, else `name@Base` fallback.
    pub fn get_symbol(&self, name: &str) -> Option<&DynSymbol> {
        if let Some(s) = self.dynsyms.get(name) {
            return Some(s);
        }
        if !name.contains('@') {
            if let Some(s) = self.dynsyms.get(&format!("{name}@Base")) {
                return Some(s);
            }
        }
        None
    }

    /// `get_exported_dynamic_symbols` — defined && dynamic && !local.
    pub fn exported_dynamic_symbols(&self) -> Vec<&DynSymbol> {
        self.dynsyms
            .values()
            .filter(|s| s.defined && s.dynamic && !s.local)
            .collect()
    }

    /// `get_undefined_dynamic_symbols` — !defined && dynamic.
    pub fn undefined_dynamic_symbols(&self) -> Vec<&DynSymbol> {
        self.dynsyms
            .values()
            .filter(|s| !s.defined && s.dynamic)
            .collect()
    }

    pub fn needed_libraries(&self) -> &[String] {
        &self.needed
    }

    /// `is_executable` — EXEC_P flag or INTERP program header.
    pub fn is_executable(&self) -> bool {
        self.flags.contains("EXEC_P") || self.interp
    }

    /// `is_public_library` — DYNAMIC flag + SONAME present.
    pub fn is_public_library(&self) -> bool {
        self.flags.contains("DYNAMIC") && !self.soname.is_empty()
    }
}

impl Default for Object {
    fn default() -> Self {
        Self::new()
    }
}

fn select_objdump() -> String {
    // state $OBJDUMP — memoized per process.
    static OD: OnceLock<String> = OnceLock::new();
    OD.get_or_init(|| {
        if arch::get_build_arch() != arch::get_host_arch() {
            if let Some(gt) = arch::arch_to_gnutriplet(&arch::get_host_arch()) {
                let cand = format!("{gt}-objdump");
                if find_command(&cand).is_some() {
                    return cand;
                }
            }
        }
        "objdump".to_string()
    })
    .clone()
}

/// `Dpkg::Shlibs::Objdump` — collection of analyzed objects.
#[derive(Default)]
pub struct Objdump {
    objects: HashMap<String, Object>,
}

impl Objdump {
    pub fn new() -> Self {
        Self::default()
    }

    /// `add_object` — keyed by `get_id`; returns the id (empty when none).
    pub fn add_object(&mut self, obj: Object) -> String {
        let id = obj.get_id().to_string();
        if !id.is_empty() {
            self.objects.insert(id.clone(), obj);
        }
        id
    }

    /// `analyze($file)` — parse and register; returns the object id.
    pub fn analyze(&mut self, file: &str) -> String {
        let obj = Object::from_file(file);
        self.add_object(obj)
    }

    /// `locate_symbol($name)` — first object (hash order) with a defined sym.
    pub fn locate_symbol(&self, name: &str) -> Option<&DynSymbol> {
        for obj in self.objects.values() {
            if let Some(sym) = obj.get_symbol(name) {
                if sym.defined {
                    return Some(sym);
                }
            }
        }
        None
    }

    pub fn get_object(&self, objid: &str) -> Option<&Object> {
        self.objects.get(objid)
    }

    /// Object ids (keys of `%{$self->{objects}}`).
    pub fn object_ids(&self) -> Vec<String> {
        self.objects.keys().cloned().collect()
    }

    pub fn has_object(&self, objid: &str) -> bool {
        self.objects.contains_key(objid)
    }
}

fn dynsym_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?x)
            ^[0-9a-f]+\ (.{7})
            \s+(\S+)
            \s+[0-9a-f]+
            (?:\s+(\S+))?
            (?:\s+(\.protected|\.hidden|\.internal|0x\S+))?
            \s+(.+)",
        )
        .unwrap()
    })
}

fn dynreloc_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\S+\s+(\S+)\s+(.+)$").unwrap())
}

fn needed_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*NEEDED\s+(\S+)").unwrap())
}

fn soname_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*SONAME\s+(\S+)").unwrap())
}

fn hash_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*HASH\s+(\S+)").unwrap())
}

fn gnuhash_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*GNU_HASH\s+(\S+)").unwrap())
}

fn runpath_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*RUNPATH\s+(\S+)").unwrap())
}

fn rpath_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*RPATH\s+(\S+)").unwrap())
}

fn fileformat_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*.+:\s*file\s+format\s+(\S+)$").unwrap())
}

fn archflags_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^architecture:\s*\S+,\s*flags\s*\S+:$").unwrap())
}

fn vis_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(\.protected|\.hidden|\.internal|0x\S+)$").unwrap())
}

fn bare_dynsym_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-f]+ (.{7})\s+(\S+)\s+[0-9a-f]+").unwrap())
}

fn reg_g_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^REG_G\d+\s+").unwrap())
}

fn copy_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^R_.*_COPY$").unwrap())
}

/// perl `split /:/` — trailing empty fields are dropped.
fn perl_split_colon(s: &str) -> Vec<String> {
    let mut parts: Vec<String> = s.split(':').map(|x| x.to_string()).collect();
    while parts.last().map(|x| x.is_empty()) == Some(true) {
        parts.pop();
    }
    parts
}
