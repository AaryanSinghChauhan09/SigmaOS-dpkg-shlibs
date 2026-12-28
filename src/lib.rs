//! SigmaOS port of the `Dpkg::Shlibs` perl module family:
//! `Dpkg::Shlibs` (library paths), `Dpkg::Shlibs::Objdump` (+`Object`),
//! `Dpkg::Shlibs::Symbol`, `Dpkg::Shlibs::SymbolFile`, and
//! `Dpkg::Shlibs::Cppfilt`.
//!
//! These modules back `dpkg-gensymbols` and `dpkg-shlibdeps`.

#![forbid(unsafe_code)]

use std::io::IsTerminal;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::OnceLock;

pub mod cppfilt;
pub mod deps;
pub mod elf;
pub mod objdump;
pub mod paths;
pub mod substvars;
pub mod symbol;
pub mod symbolfile;

pub use objdump::{Objdump, Object};
pub use paths::{
    add_library_dir, blank_library_paths, find_library, get_library_paths, setup_library_paths,
};
pub use symbol::Symbol;
pub use symbolfile::SymbolFile;

static PROGNAME: OnceLock<String> = OnceLock::new();
static QUIET_WARNINGS: AtomicI32 = AtomicI32::new(0);
static DEBUG_LEVEL: AtomicI32 = AtomicI32::new(0);
static INFO_STDERR: AtomicI32 = AtomicI32::new(0);
static LAST_ERRNO: AtomicI32 = AtomicI32::new(0);
static USE_COLOR: OnceLock<bool> = OnceLock::new();
static REQUIRED: OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> = OnceLock::new();

/// `$Dpkg::PROGNAME` — set once by the driving tool (basename of `$0`).
pub fn set_progname(name: &str) {
    let _ = PROGNAME.set(name.to_string());
}

/// Current program name for diagnostics.
pub fn progname() -> &'static str {
    PROGNAME.get().map(|s| s.as_str()).unwrap_or("dpkg-shlibs")
}

/// `report_options(quiet_warnings => ...)`.
pub fn set_quiet_warnings(quiet: bool) {
    QUIET_WARNINGS.store(quiet as i32, Ordering::Relaxed);
}

/// Current `quiet_warnings` flag.
pub fn quiet_warnings() -> bool {
    QUIET_WARNINGS.load(Ordering::Relaxed) != 0
}

/// `report_options(info_fh => ...)` — route `info()` to stderr when
/// the tool's primary document already goes to stdout.
pub fn set_info_stderr(stderr: bool) {
    INFO_STDERR.store(stderr as i32, Ordering::Relaxed);
}

/// `report_options(debug_level => ...)`.
pub fn set_debug_level(level: i32) {
    DEBUG_LEVEL.store(level, Ordering::Relaxed);
}

/// Record `$!` for a failed syscall so `syserr`/`die` report the errno.
pub fn set_errno(e: &std::io::Error) {
    LAST_ERRNO.store(e.raw_os_error().unwrap_or(0), Ordering::Relaxed);
}

/// Current `$!` errno value (0 when unset).
pub fn last_errno() -> i32 {
    LAST_ERRNO.load(Ordering::Relaxed)
}

/// Stringify the recorded `$!` errno ("" when unset).
pub fn errno_string() -> String {
    let n = LAST_ERRNO.load(Ordering::Relaxed);
    if n == 0 {
        return String::new();
    }
    std::io::Error::from_raw_os_error(n)
        .to_string()
        .split(" (os error")
        .next()
        .unwrap_or("")
        .to_string()
}

/// Whether the `setup_color` probe has already run (cached). perl
/// `fork()` children inherit this state — a forked child that reports
/// for the first time runs the probe itself and leaks ENOTTY into its
/// `die` status.
pub fn color_probed() -> bool {
    USE_COLOR.get().is_some()
}

/// perl `require`/`eval "require ..."` success: the first (cold)
/// require of a module performs file I/O whose trailing operations
/// leave `$!` cleared; warm requires (`%INC` hit) return early and
/// preserve `$!`. Models the `%INC` cache process-wide.
pub fn perl_require(module: &str) {
    let mut req = REQUIRED
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
        .lock()
        .unwrap();
    if req.insert(module.to_string()) {
        LAST_ERRNO.store(0, Ordering::Relaxed);
    }
}

/// `setup_color()` — cached `state $use_color`. `DPKG_COLORS=auto`
/// probes `-t *STDOUT or -t *STDERR`; each failed `-t` sets `$!` to
/// ENOTTY, which later leaks into `die` exit statuses.
fn setup_color() -> bool {
    *USE_COLOR.get_or_init(|| {
        let mode = std::env::var("DPKG_COLORS").unwrap_or_else(|_| "auto".to_string());
        if mode == "auto" {
            if std::io::stdout().is_terminal() {
                true
            } else {
                LAST_ERRNO.store(25, Ordering::Relaxed); // ENOTTY
                std::io::stderr().is_terminal()
            }
        } else {
            mode == "always"
        }
    })
}

/// `report_pretty($msg, $color)` — ANSI-wrap when color is enabled.
fn report_pretty(msg: &str, color: &str) -> String {
    if !setup_color() || color == "clear" {
        return msg.to_string();
    }
    let code = match color {
        "bold" => "1",
        "green" => "32",
        "yellow" => "33",
        "bold yellow" => "1;33",
        "bold red" => "1;31",
        "bold magenta" => "1;35",
        _ => return msg.to_string(),
    };
    format!("\x1b[{code}m{msg}\x1b[0m")
}

pub fn report(kind: &str, msg: &str) -> String {
    let progname = report_pretty(&format!("{}: ", progname()), "bold");
    let color = match kind {
        "warning" => "bold yellow",
        "error" => "bold red",
        "debug" => "clear",
        "info" => "green",
        "notice" => "yellow",
        "hint" => "bold blue",
        _ => "clear",
    };
    let typename = report_pretty(kind, color);
    format!("{progname}{typename}: {msg}\n")
}

/// `warning()` — stderr, suppressed by quiet_warnings.
pub fn warning(msg: &str) {
    if !quiet_warnings() {
        eprint!("{}", report("warning", msg));
    }
}

/// `info()` — `print {$info_fh} report(REPORT_INFO)`, suppressed by
/// quiet_warnings. `$info_fh` defaults to STDOUT.
pub fn info(msg: &str) {
    if quiet_warnings() {
        return;
    }
    let m = report("info", msg);
    if INFO_STDERR.load(Ordering::Relaxed) != 0 {
        eprint!("{m}");
    } else {
        print!("{m}");
    }
}

/// `debug($level, ...)` — stdout (perl `local *FH = \*STDOUT`), gated by
/// debug_level.
pub fn debug(level: i32, msg: &str) {
    if level <= DEBUG_LEVEL.load(Ordering::Relaxed) {
        print!("{}", report("debug", msg));
    }
}

/// perl `die` semantics: message printed verbatim to stderr; exit status
/// is `$!` when nonzero, else 255.
pub fn die(msg: &str) -> ! {
    eprint!("{msg}");
    let n = LAST_ERRNO.load(Ordering::Relaxed);
    std::process::exit(if n != 0 { n } else { 255 });
}

/// perl `warn()`/`warnings::warnif` — message without trailing newline
/// gets ` at FILE line N.` appended (module path as loaded).
pub fn perl_warn(msg: &str, file: &str, line: u32) {
    if msg.ends_with('\n') {
        eprint!("{msg}");
    } else {
        eprintln!("{msg} at {file} line {line}.");
    }
}

/// `printcmd(@cmd)` — `report_pretty(" @cmd\n", 'bold magenta')` to
/// stderr; shares the `setup_color` probe (and its `$!` side effect).
pub fn printcmd(args: &[String]) {
    let line = format!(" {}\n", args.join(" "));
    eprint!("{}", report_pretty(&line, "bold magenta"));
}

/// `errormsg()` — non-fatal `report(REPORT_ERROR)` to stderr.
pub fn errormsg(msg: &str) {
    eprint!("{}", report("error", msg));
}

/// `hint()` — `print report(REPORT_HINT)` to stdout, suppressed by
/// quiet_warnings.
pub fn hint(msg: &str) {
    if !quiet_warnings() {
        print!("{}", report("hint", msg));
    }
}

/// `error()` — `die report(REPORT_ERROR, ...)`; the report ends with `\n`
/// so no location suffix is appended.
pub fn error(msg: &str) -> ! {
    let m = report("error", msg);
    die(&m);
}

/// `syserr($msg, ...)` — `die report(..., "$msg: $!")`.
pub fn syserr(msg: &str) -> ! {
    let errno = errno_string();
    let full = if errno.is_empty() {
        format!("{msg}: ")
    } else {
        format!("{msg}: {errno}")
    };
    let m = report("error", &full);
    die(&m);
}

/// `error()` with sprintf-style args already formatted by caller.
pub fn errorf(fmt: &str, args: &[&str]) -> ! {
    let mut m = String::new();
    let mut it = args.iter();
    let mut chars = fmt.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%' {
            match chars.next() {
                Some('%') => m.push('%'),
                Some('s') => m.push_str(it.next().copied().unwrap_or("")),
                Some('d') | Some('i') => m.push_str(it.next().copied().unwrap_or("0")),
                _ => m.push('%'),
            }
        } else {
            m.push(c);
        }
    }
    error(&m)
}

/// `warning()` with sprintf-style `%s` args.
pub fn warningf(fmt: &str, args: &[&str]) {
    let mut m = String::new();
    let mut it = args.iter();
    let mut chars = fmt.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%' {
            match chars.next() {
                Some('%') => m.push('%'),
                Some('s') | Some('d') | Some('i') => m.push_str(it.next().copied().unwrap_or("")),
                _ => m.push('%'),
            }
        } else {
            m.push(c);
        }
    }
    warning(&m);
}

/// `version_check($version)` truthiness — the exact validity rules of
/// `Dpkg::Version::version_check` (used by `->is_valid()` and by
/// `version_compare`'s `check => 1`).
pub fn version_is_valid(v: &str) -> bool {
    if v.is_empty() {
        return false;
    }
    // Whole-string charset: [-+:.0-9a-zA-Z~]
    if !v
        .chars()
        .all(|c| matches!(c, '-' | '+' | ':' | '.' | '0'..='9' | 'a'..='z' | 'A'..='Z' | '~'))
    {
        return false;
    }
    let Ok(dv) = sigmaos_dpkg::control::DebianVersion::parse(v) else {
        return false;
    };
    // upstream version cannot be empty and must start with a digit.
    if !dv
        .upstream
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_digit())
    {
        return false;
    }
    // An explicitly empty revision ("1.0-") is invalid; perl's revision()
    // is the string "" there while an absent revision is 0.
    if dv.revision.as_deref() == Some("") {
        return false;
    }
    true
}

/// `Dpkg::Version` comparison: `version_compare($a, $b)` → Ordering.
/// Invalid versions die like `Dpkg::Version->new($v, check => 1)` +
/// `error('%s is not a valid version')`.
pub fn version_compare(a: &str, b: &str) -> std::cmp::Ordering {
    if !version_is_valid(a) {
        error(&format!("{a} is not a valid version"));
    }
    if !version_is_valid(b) {
        error(&format!("{b} is not a valid version"));
    }
    let va = sigmaos_dpkg::control::DebianVersion::parse(a)
        .unwrap_or_else(|_| error(&format!("{a} is not a valid version")));
    let vb = sigmaos_dpkg::control::DebianVersion::parse(b)
        .unwrap_or_else(|_| error(&format!("{b} is not a valid version")));
    va.cmp(&vb)
}
