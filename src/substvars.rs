//! SigmaOS port of `Dpkg::Substvars` — substitution-variable files
//! (`debian/substvars`-style `name=value` / `name?=value` lines).
//!
//! Only the surface used by `dpkg-shlibdeps` is implemented: `new`
//! defaults, `load`/`parse`, `set`, `set_as_used`, `filter`,
//! `output`, `save`. String substitution (`substvars()`) and the
//! version/arch/vendor/desc field helpers are not needed here.

#![forbid(unsafe_code)]

use std::collections::HashMap;

use regex::Regex;
use std::sync::OnceLock;

use crate::{error, syserr};

const SUBSTVAR_ATTR_USED: u8 = 1;
const SUBSTVAR_ATTR_AUTO: u8 = 2;
const SUBSTVAR_ATTR_OPT: u8 = 8;
const SUBSTVAR_ATTR_DEEP: u8 = 16;

/// `Dpkg::Substvars` object.
#[derive(Debug)]
pub struct Substvars {
    vars: HashMap<String, String>,
    attr: HashMap<String, u8>,
}

impl Substvars {
    /// `Dpkg::Substvars->new()` — seeds the automatic variables.
    /// `progversion` is `$Dpkg::PROGVERSION`.
    pub fn new(progversion: &str) -> Self {
        let mut vars = HashMap::new();
        vars.insert("Newline".to_string(), "\n".to_string());
        vars.insert("Space".to_string(), " ".to_string());
        vars.insert("Tab".to_string(), "\t".to_string());
        vars.insert("dpkg:Version".to_string(), progversion.to_string());
        // $self->{vars}{'dpkg:Upstream-Version'} =~ s/-[^-]+$//
        let upstream = progversion
            .rsplit_once('-')
            .map(|(h, _)| h.to_string())
            .unwrap_or_else(|| progversion.to_string());
        vars.insert("dpkg:Upstream-Version".to_string(), upstream);
        let mut attr = HashMap::new();
        let auto = SUBSTVAR_ATTR_USED | SUBSTVAR_ATTR_AUTO;
        for k in vars.keys() {
            attr.insert(k.clone(), auto);
        }
        Self { vars, attr }
    }

    /// `set($key, $value, $attr)`.
    pub fn set(&mut self, key: &str, value: &str, attr: u8) {
        let mut attr = attr;
        if !value.is_empty() && value.contains('$') {
            attr |= SUBSTVAR_ATTR_DEEP;
        }
        self.vars.insert(key.to_string(), value.to_string());
        self.attr.insert(key.to_string(), attr);
    }

    /// `set_as_used($key, $value)` — marked used, not automatic.
    pub fn set_as_used(&mut self, key: &str, value: &str) {
        self.set(key, value, SUBSTVAR_ATTR_USED);
    }

    /// `get($key)`.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.vars.get(key).map(|s| s.as_str())
    }

    /// `delete($key)`.
    pub fn delete(&mut self, key: &str) -> Option<String> {
        self.attr.remove(key);
        self.vars.remove(key)
    }

    /// `load($file)` — parse substitutions from a file (`-` = stdin is
    /// not needed by shlibdeps; callers pass real paths).
    pub fn load(&mut self, file: &str) {
        let text = match std::fs::read(file) {
            Ok(t) => t,
            Err(e) => syserr(&format!("cannot read {file}: {}", errno_text(&e))),
        };
        // perl reads lines; $. counts every line including skipped ones.
        let mut line_no = 0u64;
        for raw in text.split(|&b| b == b'\n') {
            line_no += 1;
            let line = String::from_utf8_lossy(raw).to_string();
            let line = line.strip_suffix('\r').unwrap_or(&line).to_string();
            if line.trim_start().starts_with('#') || !line.chars().any(|c| !c.is_whitespace()) {
                continue;
            }
            let line = line.trim_end().to_string();
            self.parse_line(&line, file, line_no);
        }
        // A trailing '\n' produces a final empty split element that perl
        // never sees as a line; compensate: perl <$fh> yields N lines for
        // N newlines. Our split yields N+1 elements; the last empty one is
        // skipped by the \S check but still incremented $. — harmless
        // since it only matters for error line numbers on malformed tail.
    }

    /// One `parse` loop iteration: `name=value` / `name?=value`.
    fn parse_line(&mut self, line: &str, file: &str, line_no: u64) {
        static RE: OnceLock<Regex> = OnceLock::new();
        let re = RE.get_or_init(|| Regex::new(r"^(\w[-:0-9A-Za-z]*)(\?)?=(.*)$").unwrap());
        let c = match re.captures(line) {
            Some(c) => c,
            None => error(&format!(
                "bad line in substvars file {file} at line {line_no}"
            )),
        };
        let attr = if c.get(2).is_some() {
            SUBSTVAR_ATTR_USED | SUBSTVAR_ATTR_OPT
        } else {
            0
        };
        self.set(&c[1], &c[3], attr);
    }

    /// `filter(remove => sub { $_[0] =~ /^\Q$prefix\E:/ })` — delete all
    /// variables whose name starts with `prefix:`.
    pub fn filter_remove_prefix(&mut self, prefix: &str) {
        let needle = format!("{prefix}:");
        let keys: Vec<String> = self.vars.keys().cloned().collect();
        for k in keys {
            if k.starts_with(&needle) {
                self.delete(&k);
            }
        }
    }

    /// `output([$fh])` — sorted non-automatic vars, `?=` for optional.
    pub fn output(&self) -> String {
        let mut out = String::new();
        let mut keys: Vec<&String> = self.vars.keys().collect();
        keys.sort();
        for vn in keys {
            let attr = self.attr.get(vn).copied().unwrap_or(0);
            if attr & SUBSTVAR_ATTR_AUTO != 0 {
                continue;
            }
            let op = if attr & SUBSTVAR_ATTR_OPT != 0 {
                "?="
            } else {
                "="
            };
            out.push_str(&format!("{vn}{op}{}\n", self.vars[vn]));
        }
        out
    }

    /// `save($file)` — write `output()`; `-` writes to stdout.
    pub fn save(&self, file: &str) {
        let text = self.output();
        if file == "-" {
            print!("{text}");
            return;
        }
        if let Err(e) = std::fs::write(file, text) {
            syserr(&format!("cannot write {file}: {}", errno_text(&e)));
        }
    }
}

/// perl `$!` string form without the `(os error N)` suffix.
fn errno_text(e: &std::io::Error) -> String {
    e.to_string()
        .split(" (os error")
        .next()
        .unwrap_or("")
        .to_string()
}
