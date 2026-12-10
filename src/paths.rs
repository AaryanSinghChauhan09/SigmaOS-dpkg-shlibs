//! Port of `Dpkg::Shlibs` — shared library search path handling:
//! `setup_library_paths`, `add_library_dir`, `get_library_paths`,
//! `find_library`, `blank_library_paths`.

use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};

use sigmaos_dpkg_architecture as arch;

use crate::elf::get_format;
use crate::objdump::canonpath;
use crate::{debug, syserr, warning};

const DEFAULT_LIBRARY_PATH: &[&str] = &["/lib", "/usr/lib"];
// XXX: Deprecated multilib paths.
const DEFAULT_MULTILIB_PATH: &[&str] = &["/lib32", "/usr/lib32", "/lib64", "/usr/lib64"];

struct Paths {
    custom: Vec<String>,
    system: Vec<String>,
    init: bool,
}

fn paths() -> &'static Mutex<Paths> {
    static P: OnceLock<Mutex<Paths>> = OnceLock::new();
    P.get_or_init(|| {
        Mutex::new(Paths {
            custom: Vec::new(),
            system: Vec::new(),
            init: false,
        })
    })
}

/// `Dpkg::BuildAPI::get_build_api()` with no control object — the
/// `DPKG_BUILD_API` env var, undef → 0 for our numeric uses.
fn build_api() -> i64 {
    std::env::var("DPKG_BUILD_API")
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0)
}

/// `state %visited` — persists for the process lifetime like perl.
fn visited_files() -> &'static Mutex<HashSet<String>> {
    static V: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    V.get_or_init(|| Mutex::new(HashSet::new()))
}

/// `parse_ldso_conf($file)` — recursive with a visited set.
fn parse_ldso_conf(file: &str) {
    let content = match std::fs::read_to_string(file) {
        Ok(c) => c,
        Err(_) => syserr(&format!("cannot open {file}")),
    };
    visited_files().lock().unwrap().insert(file.to_string());
    for raw in content.lines() {
        let mut line = raw.to_string();
        if line.trim().is_empty() {
            continue;
        }
        // chomp then s{/+$}{}
        while line.ends_with('/') {
            line.pop();
        }
        if let Some(c) = include_re().captures(&line) {
            // /^include\s+(\S.*\S)\s*$/
            for inc in glob_simple(&c[1]) {
                if std::path::Path::new(&inc).exists()
                    && !visited_files().lock().unwrap().contains(&inc)
                {
                    parse_ldso_conf(&inc);
                }
            }
        } else if line.trim_start().starts_with('/') {
            let libdir = line.trim_start().to_string();
            let exists = {
                let p = paths().lock().unwrap();
                p.custom.contains(&libdir) || p.system.contains(&libdir)
            };
            if !exists {
                paths().lock().unwrap().system.push(libdir);
            }
        }
    }
}

fn include_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"^include\s+(\S.*\S)\s*$").unwrap())
}

/// Minimal glob for ld.so.conf `include` patterns: supports `*` and `?`
/// in the last path component (the common `/etc/ld.so.conf.d/*.conf` case).
fn glob_simple(pattern: &str) -> Vec<String> {
    if !pattern.contains('*') && !pattern.contains('?') {
        return vec![pattern.to_string()];
    }
    let (dir, filepat) = match pattern.rfind('/') {
        Some(i) => (&pattern[..=i], &pattern[i + 1..]),
        None => ("", pattern),
    };
    let dir = if dir.is_empty() { "." } else { dir };
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if glob_match(filepat, &name) {
                out.push(format!("{dir}{name}"));
            }
        }
    }
    out.sort();
    out
}

fn glob_match(pat: &str, s: &str) -> bool {
    // perl glob() semantics for our subset: * ? [...]
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = s.chars().collect();
    glob_rec(&p, 0, &t, 0)
}

fn glob_rec(p: &[char], mut pi: usize, t: &[char], mut ti: usize) -> bool {
    while pi < p.len() {
        match p[pi] {
            '*' => {
                // collapse consecutive stars
                while pi < p.len() && p[pi] == '*' {
                    pi += 1;
                }
                if pi == p.len() {
                    return true;
                }
                for k in ti..=t.len() {
                    if glob_rec(p, pi, t, k) {
                        return true;
                    }
                }
                return false;
            }
            '?' => {
                if ti >= t.len() {
                    return false;
                }
                pi += 1;
                ti += 1;
            }
            '[' => {
                if ti >= t.len() {
                    return false;
                }
                let mut j = pi + 1;
                let neg = j < p.len() && (p[j] == '!' || p[j] == '^');
                if neg {
                    j += 1;
                }
                let mut matched = false;
                let mut first = true;
                while j < p.len() && (p[j] != ']' || first) {
                    first = false;
                    if j + 2 < p.len() && p[j + 1] == '-' && p[j + 2] != ']' {
                        if t[ti] >= p[j] && t[ti] <= p[j + 2] {
                            matched = true;
                        }
                        j += 3;
                    } else {
                        if t[ti] == p[j] {
                            matched = true;
                        }
                        j += 1;
                    }
                }
                if j >= p.len() {
                    return false; // unterminated [
                }
                if matched == neg {
                    return false;
                }
                pi = j + 1;
                ti += 1;
            }
            '\\' if pi + 1 < p.len() => {
                if ti >= t.len() || t[ti] != p[pi + 1] {
                    return false;
                }
                pi += 2;
                ti += 1;
            }
            c => {
                if ti >= t.len() || t[ti] != c {
                    return false;
                }
                pi += 1;
                ti += 1;
            }
        }
    }
    ti == t.len()
}

/// `blank_library_paths`.
pub fn blank_library_paths() {
    let mut p = paths().lock().unwrap();
    p.custom.clear();
    p.system.clear();
    p.init = true;
}

/// `setup_library_paths` — populate system paths from defaults,
/// multiarch dirs and `/etc/ld.so.conf`.
pub fn setup_library_paths() {
    {
        let mut p = paths().lock().unwrap();
        p.custom.clear();
        p.system.clear();
    }

    // XXX: Deprecated. Update library paths with LD_LIBRARY_PATH.
    if let Ok(ldpath) = std::env::var("LD_LIBRARY_PATH") {
        if !ldpath.is_empty() {
            let cwd = std::env::current_dir()
                .map(|d| d.to_string_lossy().to_string())
                .unwrap_or_default();
            for path in perl_split_colon(&ldpath) {
                let path = path.trim_end_matches('/');
                // Cwd::realpath — canonicalize; skip when it fails.
                let realpath = std::fs::canonicalize(path)
                    .ok()
                    .map(|d| d.to_string_lossy().to_string());
                let Some(realpath) = realpath else { continue };
                if realpath.starts_with(&cwd) {
                    if build_api() >= 1 {
                        crate::error("use -l option instead of LD_LIBRARY_PATH");
                    } else {
                        warning(
                            "deprecated use of LD_LIBRARY_PATH with private library directory which interferes with cross-building, please use -l option instead",
                        );
                    }
                }
                if build_api() >= 1 {
                    continue;
                }
                // XXX: deprecated; goes to system paths.
                let mut p = paths().lock().unwrap();
                if !p.system.iter().any(|x| x == path) {
                    p.system.push(path.to_string());
                }
            }
        }
    }

    // Cross-build / cross-compiler multiarch detection.
    let mut multiarch: Option<String> = None;
    let target = std::env::var("DEB_TARGET_GNU_TYPE").unwrap_or_default();
    let build = std::env::var("DEB_BUILD_GNU_TYPE").unwrap_or_default();
    if !target.is_empty() && target != build {
        multiarch = arch::gnu_to_multiarch(&target);
    }
    if arch::get_build_arch() != arch::get_host_arch() {
        multiarch = arch::arch_to_multiarch(&arch::get_host_arch());
    }
    if let Some(ma) = multiarch {
        let mut p = paths().lock().unwrap();
        p.system.push(format!("/lib/{ma}"));
        p.system.push(format!("/usr/lib/{ma}"));
    }

    {
        let mut p = paths().lock().unwrap();
        for d in DEFAULT_LIBRARY_PATH {
            p.system.push((*d).to_string());
        }
    }

    // Update library paths with ld.so config.
    if std::path::Path::new("/etc/ld.so.conf").exists() {
        parse_ldso_conf("/etc/ld.so.conf");
    }

    {
        let mut p = paths().lock().unwrap();
        for d in DEFAULT_MULTILIB_PATH {
            p.system.push((*d).to_string());
        }
        p.init = true;
    }
}

/// `add_library_dir($dir)`.
pub fn add_library_dir(dir: &str) {
    {
        let p = paths().lock().unwrap();
        if !p.init {
            drop(p);
            setup_library_paths();
        }
    }
    paths().lock().unwrap().custom.push(dir.to_string());
}

/// `get_library_paths` — custom dirs first, then system dirs.
pub fn get_library_paths() -> Vec<String> {
    {
        let p = paths().lock().unwrap();
        if !p.init {
            drop(p);
            setup_library_paths();
        }
    }
    let p = paths().lock().unwrap();
    let mut out = p.custom.clone();
    out.extend(p.system.iter().cloned());
    out
}

/// `find_library($soname, \@rpath, $format, $root)` — locate matching-ABI
/// copies of `$soname` under rpath + library paths.
pub fn find_library(lib: &str, rpath: &[String], format: &str, root: &str) -> Vec<String> {
    {
        let p = paths().lock().unwrap();
        if !p.init {
            drop(p);
            setup_library_paths();
        }
    }
    let (custom, system) = {
        let p = paths().lock().unwrap();
        (p.custom.clone(), p.system.clone())
    };
    let mut librarypaths: Vec<String> = rpath.to_vec();
    librarypaths.extend(custom);
    librarypaths.extend(system);

    let root = root.trim_end_matches('/');
    let mut libs = Vec::new();
    for dir in librarypaths {
        let checkdir = format!("{root}{dir}");
        let candidate = format!("{checkdir}/{lib}");
        if std::path::Path::new(&candidate).exists() {
            let libformat = get_format(&candidate);
            match libformat {
                None => {
                    warning(&format!("unknown executable format in file '{candidate}'"));
                }
                Some(lf) if lf == format => {
                    libs.push(canonpath(&candidate));
                }
                Some(lf) => {
                    debug(
                        1,
                        &format!("Skipping lib {candidate}, libabi=<{lf}> != objabi=<{format}>"),
                    );
                }
            }
        }
    }
    libs
}

/// perl `split /:/` — trailing empty fields dropped, middles kept.
fn perl_split_colon(s: &str) -> Vec<String> {
    let mut parts: Vec<String> = s.split(':').map(|x| x.to_string()).collect();
    while parts.last().map(|x| x.is_empty()) == Some(true) {
        parts.pop();
    }
    parts
}
