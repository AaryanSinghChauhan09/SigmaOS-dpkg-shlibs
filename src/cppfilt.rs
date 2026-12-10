//! Port of `Dpkg::Shlibs::Cppfilt` — persistent `c++filt` child
//! processes per demangling type with a last-result cache.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Mutex, OnceLock};

use crate::{set_errno, syserr};

struct Filt {
    child: Child,
    from: ChildStdin,
    to: BufReader<std::process::ChildStdout>,
    last_symbol: String,
    last_result: Option<String>,
}

fn cppfilts() -> &'static Mutex<HashMap<String, Filt>> {
    static F: OnceLock<Mutex<HashMap<String, Filt>>> = OnceLock::new();
    F.get_or_init(|| Mutex::new(HashMap::new()))
}

/// `get_cppfilt($type)` — spawn `c++filt --format=$type` once per type.
fn get_cppfilt(filts: &mut HashMap<String, Filt>, type_: &str) -> Result<(), ()> {
    if filts.contains_key(type_) {
        return Ok(());
    }
    let mut child = match Command::new("c++filt")
        .arg(format!("--format={type_}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            set_errno(&e);
            return Err(());
        }
    };
    let from = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    filts.insert(
        type_.to_string(),
        Filt {
            child,
            from,
            to: BufReader::new(stdout),
            last_symbol: String::new(),
            last_result: None,
        },
    );
    Ok(())
}

/// `cppfilt_demangle($symbol, $type)` — demangle via the persistent
/// `c++filt`; returns `None` when the symbol could not be demangled.
pub fn demangle(symbol: &str, type_: &str) -> Option<String> {
    let mut filts = cppfilts().lock().unwrap();
    if get_cppfilt(&mut filts, type_).is_err() {
        syserr("unable to execute c++filt");
    }
    let filt = filts.get_mut(type_).unwrap();
    if filt.last_symbol != symbol {
        // This write/read should not deadlock: c++filt flushes on LF.
        if writeln!(filt.from, "{symbol}").is_err() {
            return None;
        }
        let _ = filt.from.flush();
        let mut demangled = String::new();
        match filt.to.read_line(&mut demangled) {
            Ok(0) | Err(_) => return None,
            Ok(_) => {}
        }
        // chop — removes the last character unconditionally
        demangled.pop();
        if demangled == symbol {
            demangled = String::new();
        }
        let result = if demangled.is_empty() {
            None
        } else {
            Some(demangled)
        };
        filt.last_symbol = symbol.to_string();
        filt.last_result = result.clone();
        return result;
    }
    filt.last_result.clone()
}

/// `cppfilt_demangle_cpp($symbol)` — auto format.
pub fn demangle_cpp(symbol: &str) -> Option<String> {
    demangle(symbol, "auto")
}

/// `terminate_cppfilts` — close pipes and reap children (END block).
pub fn terminate() {
    let mut filts = cppfilts().lock().unwrap();
    for (_, mut f) in filts.drain() {
        // Closing stdin makes c++filt exit on EOF, then reap it.
        drop(f.from);
        let _ = f.child.wait();
    }
}
