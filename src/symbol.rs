//! Port of `Dpkg::Shlibs::Symbol` — a symbol or pattern entry from a
//! symbols file, including tags, alias/regex patterns and pattern
//! matches.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::{Rc, Weak};
use std::sync::OnceLock;

use regex::Regex;

use sigmaos_dpkg_architecture as arch;

use crate::cppfilt;
use crate::{error, version_compare, warning};

/// Supported alias types in matching-preference order.
pub const ALIAS_TYPES: [&str; 2] = ["c++", "symver"];

pub type SymRef = Rc<RefCell<Symbol>>;

/// `$self->{pattern}` — pattern type plus matched symbol refs.
#[derive(Debug)]
pub struct Pattern {
    pub ptype: String,
    pub matches: Vec<SymRef>,
    pub regex: Option<Regex>,
}

/// `Dpkg::Shlibs::Symbol`.
#[derive(Debug)]
pub struct Symbol {
    /// `$self->{symbol}` — raw symbol name (undef before parse).
    pub symbol: Option<String>,
    /// `$self->{symbol_templ}` — template used in template-mode output.
    pub symbol_templ: Option<String>,
    /// `$self->{symbol_quoted}` — quote char when the template needs it.
    pub symbol_quoted: Option<String>,
    /// `$self->{minver}` — minimum version string (undef possible).
    pub minver: Option<String>,
    /// `$self->{dep_id}` — dependency index, stringified like perl.
    pub dep_id: String,
    /// `$self->{deprecated}` — falsy 0 or the deprecation version.
    pub deprecated: Option<String>,
    pub tags: HashMap<String, Option<String>>,
    pub tagorder: Vec<String>,
    pub pattern: Option<Pattern>,
    /// `$self->{matching_pattern}` — back-reference from a pattern match.
    pub matching_pattern: Option<Weak<RefCell<Symbol>>>,
}

fn symref(s: Symbol) -> SymRef {
    Rc::new(RefCell::new(s))
}

impl Symbol {
    /// `Symbol->new(%args)`.
    pub fn new() -> SymRef {
        symref(Symbol {
            symbol: None,
            symbol_templ: None,
            symbol_quoted: None,
            minver: None,
            dep_id: "0".to_string(),
            deprecated: None,
            tags: HashMap::new(),
            tagorder: Vec::new(),
            pattern: None,
            matching_pattern: None,
        })
    }

    /// Perl `Storable::dclone` + field overrides — deep clone.
    /// `symbol` overrides `$self->{symbol}` when provided.
    pub fn clone_deep(&self, symbol: Option<String>) -> SymRef {
        let mut tags = HashMap::new();
        for (k, v) in &self.tags {
            tags.insert(k.clone(), v.clone());
        }
        let pattern = self.pattern.as_ref().map(|p| Pattern {
            ptype: p.ptype.clone(),
            // dclone deep-copies matches; sharing the Rc preserves the
            // identity `get_pattern()` relies on.
            matches: p.matches.to_vec(),
            regex: p.regex.clone(),
        });
        symref(Symbol {
            symbol: symbol.or_else(|| self.symbol.clone()),
            symbol_templ: self.symbol_templ.clone(),
            symbol_quoted: self.symbol_quoted.clone(),
            minver: self.minver.clone(),
            dep_id: self.dep_id.clone(),
            deprecated: self.deprecated.clone(),
            tags,
            tagorder: self.tagorder.clone(),
            pattern,
            matching_pattern: self.matching_pattern.clone(),
        })
    }

    /// `parse_tagspec($tagspec)` — `(tag1=t1|tag2|...)` prefix; returns
    /// the remaining string, or `None` when no tag spec was present.
    pub fn parse_tagspec(&mut self, tagspec: &str) -> Option<String> {
        let c = tagspec_re().captures(tagspec)?;
        let inner = c.get(1).map(|m| m.as_str()).unwrap_or("");
        if inner.is_empty() {
            return None;
        }
        let rest = c.get(2).map(|m| m.as_str()).unwrap_or("").to_string();
        for tag in inner.split('|') {
            if let Some(eq) = tag.find('=') {
                self.add_tag_inner(&tag[..eq], Some(tag[eq + 1..].to_string()));
            } else {
                self.add_tag_inner(tag, None);
            }
        }
        Some(rest)
    }

    /// `parse_symbolspec($spec, default_minver => ...)`.
    pub fn parse_symbolspec(&mut self, symbolspec: &str, default_minver: Option<&str>) -> bool {
        let mut symbol: Option<String> = None;
        let mut symbol_templ: Option<String> = None;
        let mut symbol_quoted: Option<String> = None;
        let mut rest: Option<String> = None;

        if let Some(sym_after_tags) = self.parse_tagspec(symbolspec) {
            // /^(['"])/ then /^(q)(.*?)q(.*)$/ — Rust regex has no
            // backreferences, so the quote handling is manual.
            let q = sym_after_tags.chars().next();
            if q == Some('\'') || q == Some('"') {
                let qc = q.unwrap();
                let rest_of = &sym_after_tags[qc.len_utf8()..];
                if let Some(close) = rest_of.find(qc) {
                    symbol_quoted = Some(qc.to_string());
                    symbol_templ = Some(rest_of[..close].to_string());
                    symbol = Some(rest_of[..close].to_string());
                    rest = Some(rest_of[close + qc.len_utf8()..].to_string());
                }
            }
            if symbol.is_none() {
                if let Some(c) = nonspace_re().captures(&sym_after_tags) {
                    symbol_templ = Some(c[1].to_string());
                    symbol = Some(c[1].to_string());
                    rest = Some(c.get(2).map(|m| m.as_str()).unwrap_or("").to_string());
                }
            }
            if symbol.is_none() {
                error(&format!("symbol name unspecified: {symbolspec}"));
            }
        } else if let Some(c) = nonspace_re().captures(symbolspec) {
            symbol = Some(c[1].to_string());
            rest = Some(c.get(2).map(|m| m.as_str()).unwrap_or("").to_string());
        } else {
            return false;
        }

        self.symbol = symbol;
        self.symbol_templ = symbol_templ;
        if symbol_quoted.is_some() {
            self.symbol_quoted = symbol_quoted;
        }

        let rest_str = rest.unwrap_or_default();
        if let Some(c) = minver_re().captures(&rest_str) {
            self.minver = Some(c[1].to_string());
            self.dep_id = c.get(2).map(|m| m.as_str()).unwrap_or("0").to_string();
        } else if let Some(dmv) = default_minver {
            self.minver = Some(dmv.to_string());
            self.dep_id = "0".to_string();
        } else {
            return false;
        }
        true
    }

    /// `initialize` — hook called by SymbolFile::create_symbol.
    /// Implemented as `initialize_sym` on SymRef below (needs Rc for
    /// pattern back-references only in create_pattern_match).
    pub fn name(&self) -> Option<&str> {
        self.symbol.as_deref()
    }

    /// `get_symboltempl` — falls back to symbol name.
    pub fn templ(&self) -> Option<&str> {
        self.symbol_templ.as_deref().or(self.symbol.as_deref())
    }

    /// `set_symbolname($name,$templ,$quoted)` — all args optional.
    pub fn set_symbolname_fields(
        &mut self,
        name: Option<String>,
        templ: Option<String>,
        quoted: Option<String>,
    ) {
        let name = name.or_else(|| self.symbol.clone());
        let mut templ = templ;
        if templ.is_none() {
            if let Some(n) = &name {
                if n.contains(char::is_whitespace) {
                    templ = Some(n.clone());
                }
            }
        }
        let mut quoted = quoted;
        if quoted.is_none() {
            if let Some(t) = &templ {
                if t.contains(char::is_whitespace) {
                    quoted = Some("\"".to_string());
                }
            }
        }
        self.symbol = name;
        self.symbol_templ = templ;
        if quoted.is_some() {
            self.symbol_quoted = quoted;
        } else {
            self.symbol_quoted = None;
        }
    }

    /// `has_tags`.
    pub fn has_tags(&self) -> bool {
        !self.tagorder.is_empty()
    }

    /// `add_tag` — returns true when newly added.
    pub fn add_tag_inner(&mut self, tagname: &str, tagval: Option<String>) -> bool {
        if self.tags.contains_key(tagname) {
            self.tags.insert(tagname.to_string(), tagval);
            false
        } else {
            self.tags.insert(tagname.to_string(), tagval);
            self.tagorder.push(tagname.to_string());
            true
        }
    }

    /// `delete_tag`.
    pub fn delete_tag_inner(&mut self, tagname: &str) -> bool {
        if self.tags.remove(tagname).is_some() {
            self.tagorder.retain(|t| t != tagname);
            true
        } else {
            false
        }
    }

    /// `has_tag`.
    pub fn has_tag_inner(&self, tag: &str) -> bool {
        self.tags.contains_key(tag)
    }

    /// `get_tag_value`.
    pub fn tag_value(&self, tag: &str) -> Option<&Option<String>> {
        self.tags.get(tag)
    }

    /// `equals($other, versioning=>1, tags=>1)`.
    pub fn equals(&self, other: &Symbol, versioning: bool, tags: bool) -> bool {
        if perl_ne_str(self.symbol.as_deref(), other.symbol.as_deref()) {
            return false;
        }
        if versioning {
            if perl_ne_str(self.minver.as_deref(), other.minver.as_deref()) {
                return false;
            }
            if self.dep_id != other.dep_id {
                return false;
            }
        }
        if tags {
            if self.tagorder.len() != other.tagorder.len() {
                return false;
            }
            for (i, tag) in self.tagorder.iter().enumerate() {
                if tag != &other.tagorder[i] {
                    return false;
                }
                let sv = self.tags.get(tag);
                let ov = other.tags.get(tag);
                match (sv, ov) {
                    (Some(a), Some(b)) => {
                        if perl_ne_optstr(a.as_deref(), b.as_deref()) {
                            return false;
                        }
                    }
                    (Some(_), None) | (None, Some(_)) => return false,
                    (None, None) => {}
                }
            }
        }
        true
    }

    /// `is_optional`.
    pub fn is_optional(&self) -> bool {
        self.tags.contains_key("optional")
    }

    /// `is_arch_specific`.
    pub fn is_arch_specific(&self) -> bool {
        self.tags.contains_key("arch")
    }

    /// `arch_is_concerned($arch)`.
    pub fn arch_is_concerned(&self, arch_name: Option<&str>) -> bool {
        let arches = self.tags.get("arch").and_then(|v| v.as_deref());
        if let (Some(a), Some(list)) = (arch_name, arches) {
            let items = perl_split_arch(list);
            let strs: Vec<String> = items;
            if !arch::arch_is_concerned(a, &strs) {
                return false;
            }
        }
        let (bits, endian) = arch_name.map(arch::arch_abiattrs).unwrap_or((None, None));
        if let (Some(b), Some(want)) =
            (&bits, self.tags.get("arch-bits").and_then(|v| v.as_deref()))
        {
            if b != want {
                return false;
            }
        }
        if let (Some(e), Some(want)) = (
            &endian,
            self.tags.get("arch-endian").and_then(|v| v.as_deref()),
        ) {
            if e != want {
                return false;
            }
        }
        true
    }

    /// `get_pattern` — back-reference to the matching pattern.
    pub fn get_pattern(&self) -> Option<SymRef> {
        self.matching_pattern.as_ref().and_then(|w| w.upgrade())
    }

    /// `init_pattern($type)`.
    pub fn init_pattern_inner(&mut self, ptype: &str) {
        self.pattern = Some(Pattern {
            ptype: ptype.to_string(),
            matches: Vec::new(),
            regex: None,
        });
    }

    /// `is_pattern`.
    pub fn is_pattern(&self) -> bool {
        self.pattern.is_some()
    }

    /// `get_pattern_type`.
    pub fn pattern_type(&self) -> String {
        self.pattern
            .as_ref()
            .map(|p| p.ptype.clone())
            .unwrap_or_default()
    }

    /// `get_alias_type` — subtype after `alias-` or ''.
    pub fn alias_type(&self) -> String {
        self.pattern_type()
            .strip_prefix("alias-")
            .map(|s| s.to_string())
            .unwrap_or_default()
    }

    /// `get_pattern_matches`.
    pub fn pattern_matches(&self) -> Vec<SymRef> {
        self.pattern
            .as_ref()
            .map(|p| p.matches.clone())
            .unwrap_or_default()
    }

    /// `convert_to_alias($rawname, $type)`.
    pub fn convert_to_alias(&self, rawname: &str, type_: Option<&str>) -> Option<String> {
        let t = type_
            .map(|s| s.to_string())
            .unwrap_or_else(|| self.alias_type());
        if t.is_empty() {
            return None;
        }
        if t == "symver" {
            // /\@([^@]+)$/ — version after the last @
            if let Some(pos) = rawname.rfind('@') {
                let tail = &rawname[pos + 1..];
                if !tail.is_empty() && !tail.contains('@') {
                    return Some(tail.to_string());
                }
            }
            return None;
        }
        if rawname.starts_with("_Z") && t == "c++" {
            return cppfilt::demangle_cpp(rawname);
        }
        None
    }

    /// `get_tagspec`.
    pub fn tagspec(&self) -> String {
        if !self.has_tags() {
            return String::new();
        }
        let mut tags = Vec::new();
        for tagname in &self.tagorder {
            match self.tags.get(tagname) {
                Some(Some(v)) => tags.push(format!("{tagname}={v}")),
                _ => tags.push(tagname.clone()),
            }
        }
        format!("({})", tags.join("|"))
    }

    /// `get_symbolspec($template_mode)`.
    pub fn symbolspec(&self, template_mode: bool) -> String {
        let mut spec = String::new();
        if let Some(dep) = &self.deprecated {
            spec.push_str(&format!("#MISSING: {dep}#"));
        }
        spec.push(' ');
        if template_mode {
            if self.has_tags() {
                let q = self.symbol_quoted.as_deref().unwrap_or("");
                spec.push_str(&format!(
                    "{}{}{}{}",
                    self.tagspec(),
                    q,
                    self.templ().unwrap_or(""),
                    q
                ));
            } else {
                spec.push_str(self.templ().unwrap_or(""));
            }
        } else {
            spec.push_str(self.symbol.as_deref().unwrap_or(""));
        }
        match &self.minver {
            Some(mv) => spec.push_str(&format!(" {mv}")),
            None => {
                perl_uninit_warn("minver", "concatenation (.) or string", "Symbol.pm", 448);
                spec.push(' ');
            }
        }
        if perl_truthy(&self.dep_id) {
            spec.push_str(&format!(" {}", self.dep_id));
        }
        spec
    }

    /// `mark_found_in_library($minver, $arch)`.
    pub fn mark_found_in_library(&mut self, minver: &str, arch_name: &str) {
        if self.deprecated.is_some() {
            self.deprecated = None;
            if !self.is_optional() {
                self.minver = Some(minver.to_string());
            }
        } else {
            let cur = self.minver.clone().unwrap_or_default();
            if version_compare(minver, &cur) == std::cmp::Ordering::Less {
                self.minver = Some(minver.to_string());
            }
        }
        if self.pattern.is_none() && !self.arch_is_concerned(Some(arch_name)) {
            self.delete_tag_inner("arch");
            self.delete_tag_inner("arch-bits");
            self.delete_tag_inner("arch-endian");
        }
    }

    /// `mark_not_found_in_library($minver, $arch)`.
    pub fn mark_not_found_in_library(&mut self, minver: &str, arch_name: &str) {
        if !self.arch_is_concerned(Some(arch_name)) {
            return;
        }
        if self.deprecated.is_some() {
            if self.is_optional() {
                self.deprecated = Some(minver.to_string());
            }
        } else {
            let cur = self.minver.clone().unwrap_or_default();
            if version_compare(minver, &cur) == std::cmp::Ordering::Greater {
                self.deprecated = Some(minver.to_string());
            }
        }
    }

    /// `is_legitimate($arch)`.
    pub fn is_legitimate(&self, arch_name: &str) -> bool {
        self.deprecated.is_none() && self.arch_is_concerned(Some(arch_name))
    }

    /// `matches_rawname($rawname)` — pattern matching against raw name.
    pub fn matches_rawname(&self, rawname: &str) -> bool {
        let mut target = rawname.to_string();
        let mut ok = true;
        let mut do_eq_match = true;
        if let Some(p) = &self.pattern {
            for tag in &self.tagorder {
                if ALIAS_TYPES.contains(&tag.as_str()) {
                    match self.convert_to_alias(&target, Some(tag)) {
                        Some(t) => {
                            target = t;
                            ok = true;
                        }
                        None => ok = false,
                    }
                } else if tag == "regex" {
                    do_eq_match = false;
                    ok = p
                        .regex
                        .as_ref()
                        .map(|re| re.is_match(&target))
                        .unwrap_or(false);
                }
                if !ok {
                    break;
                }
            }
        }
        if ok && do_eq_match {
            ok = target == self.symbol.as_deref().unwrap_or("");
        }
        ok
    }
}

// ---------------------------------------------------------------------
// SymRef-level helpers
// ---------------------------------------------------------------------

/// `Symbol->new(symbol => $name, minver => $minver)` convenience.
pub fn sym_with(symbol: &str, minver: &str) -> SymRef {
    let s = Symbol::new();
    {
        let mut b = s.borrow_mut();
        b.symbol = Some(symbol.to_string());
        b.minver = Some(minver.to_string());
    }
    s
}

/// `Symbol->new(%args)` + `parse_symbolspec` — `create_symbol`'s inner
/// symbol factory. `deprecated` presets `$self->{deprecated}`.
pub fn sym_from_spec(
    spec: &str,
    default_minver: Option<&str>,
    deprecated: Option<String>,
) -> Option<SymRef> {
    let s = Symbol::new();
    {
        let mut b = s.borrow_mut();
        b.deprecated = deprecated;
    }
    if s.borrow_mut().parse_symbolspec(spec, default_minver) {
        Some(s)
    } else {
        None
    }
}

/// `initialize` — pattern-type detection and tag-driven init.
pub fn initialize(sym: &SymRef, _arch_name: &str) {
    let mut b = sym.borrow_mut();
    let mut pattern_type: Option<String> = None;
    if b.tags.contains_key("c++") {
        pattern_type = Some("alias-c++".to_string());
    }
    let name = b.symbol.clone().unwrap_or_default();
    if let Some(caps) = wildcard_re().captures(&name) {
        let rest = caps[1].to_string();
        b.add_tag_inner("symver", None);
        b.add_tag_inner("optional", None);
        b.symbol = Some(rest);
    }
    let name = b.symbol.clone().unwrap_or_default();
    if b.tags.contains_key("symver") {
        pattern_type = Some(match pattern_type {
            Some(_) => "generic".to_string(),
            None => "alias-symver".to_string(),
        });
        let spec = b.symbolspec(true);
        if name.contains('@') {
            warning(&format!(
                "symver tag with versioned symbol will not match: {spec}"
            ));
        }
        if name == "Base" {
            error(&format!(
                "you can't use symver tag to catch unversioned symbols: {spec}"
            ));
        }
    }
    if b.tags.contains_key("regex") {
        let regex_src = b.symbol.clone().unwrap_or_default();
        match Regex::new(&regex_src) {
            Ok(re) => {
                b.init_pattern_inner("generic");
                if let Some(p) = b.pattern.as_mut() {
                    p.regex = Some(re);
                }
            }
            Err(e) => {
                error(&format!("Sequence (?{regex_src}) not recognized: {e}"));
            }
        }
        return;
    }
    if let Some(pt) = pattern_type {
        b.init_pattern_inner(&pt);
    }
}

/// `create_pattern_match(%opts)` on a SymRef — clones minus pattern,
/// registers in the pattern's match list, sets the back-reference.
pub fn create_pattern_match(pat: &SymRef, symbol_name: Option<String>) -> Option<SymRef> {
    pat.borrow().pattern.as_ref()?;
    let newsym = pat.borrow().clone_deep(symbol_name);
    {
        let mut n = newsym.borrow_mut();
        // Leave out 'pattern' while cloning (perl deletes it pre-clone).
        n.pattern = None;
        n.set_symbolname_fields(None, None, None);
        n.matching_pattern = Some(Rc::downgrade(pat));
    }
    pat.borrow_mut()
        .pattern
        .as_mut()
        .unwrap()
        .matches
        .push(newsym.clone());
    Some(newsym)
}

pub fn mark_found(sym: &SymRef, minver: &str, arch_name: &str) {
    sym.borrow_mut().mark_found_in_library(minver, arch_name);
}

pub fn mark_not_found(sym: &SymRef, minver: &str, arch_name: &str) {
    sym.borrow_mut()
        .mark_not_found_in_library(minver, arch_name);
}

pub fn get_symbolname(sym: &SymRef) -> String {
    sym.borrow().symbol.clone().unwrap_or_default()
}

pub fn get_symboltempl(sym: &SymRef) -> String {
    sym.borrow().templ().unwrap_or("").to_string()
}

pub fn get_symbolspec(sym: &SymRef, template_mode: bool) -> String {
    sym.borrow().symbolspec(template_mode)
}

pub fn get_alias_type(sym: &SymRef) -> String {
    sym.borrow().alias_type()
}

pub fn get_pattern_type(sym: &SymRef) -> String {
    sym.borrow().pattern_type()
}

pub fn get_pattern_matches(sym: &SymRef) -> Vec<SymRef> {
    sym.borrow().pattern_matches()
}

pub fn get_pattern(sym: &SymRef) -> Option<SymRef> {
    sym.borrow().get_pattern()
}

pub fn is_pattern(sym: &SymRef) -> bool {
    sym.borrow().is_pattern()
}

pub fn is_legitimate(sym: &SymRef, arch_name: &str) -> bool {
    sym.borrow().is_legitimate(arch_name)
}

pub fn is_optional(sym: &SymRef) -> bool {
    sym.borrow().is_optional()
}

pub fn arch_is_concerned(sym: &SymRef, arch_name: &str) -> bool {
    sym.borrow().arch_is_concerned(Some(arch_name))
}

pub fn matches_rawname(sym: &SymRef, rawname: &str) -> bool {
    sym.borrow().matches_rawname(rawname)
}

pub fn convert_to_alias(sym: &SymRef, rawname: &str, type_: Option<&str>) -> Option<String> {
    sym.borrow().convert_to_alias(rawname, type_)
}

pub fn has_tag(sym: &SymRef, tag: &str) -> bool {
    sym.borrow().has_tag_inner(tag)
}

pub fn add_tag(sym: &SymRef, tag: &str, val: Option<String>) -> bool {
    sym.borrow_mut().add_tag_inner(tag, val)
}

pub fn equals(a: &SymRef, b: &SymRef, versioning: bool, tags: bool) -> bool {
    a.borrow().equals(&b.borrow(), versioning, tags)
}

pub fn get_minver(sym: &SymRef) -> Option<String> {
    sym.borrow().minver.clone()
}

pub fn get_dep_id(sym: &SymRef) -> String {
    sym.borrow().dep_id.clone()
}

pub fn get_deprecated(sym: &SymRef) -> Option<String> {
    sym.borrow().deprecated.clone()
}

pub fn set_deprecated(sym: &SymRef, v: Option<String>) {
    sym.borrow_mut().deprecated = v;
}

pub fn set_minver(sym: &SymRef, v: Option<String>) {
    sym.borrow_mut().minver = v;
}

/// perl `split /[\s,]+/` — keeps a leading empty field.
fn perl_split_arch(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_sep = true;
    for ch in s.chars() {
        if ch.is_whitespace() || ch == ',' {
            if !in_sep {
                out.push(std::mem::take(&mut cur));
                in_sep = true;
            }
        } else {
            in_sep = false;
            cur.push(ch);
        }
    }
    if !in_sep {
        out.push(cur);
    }
    if s.chars().next().map(|c| c.is_whitespace() || c == ',') == Some(true) {
        out.insert(0, String::new());
    }
    out
}

/// perl truthiness for strings: false only for "" and "0".
pub fn perl_truthy(s: &str) -> bool {
    !(s.is_empty() || s == "0")
}

fn perl_ne_str(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => x != y,
        (None, None) => false,
        _ => true,
    }
}

fn perl_ne_optstr(a: Option<&str>, b: Option<&str>) -> bool {
    perl_ne_str(a, b)
}

/// `Use of uninitialized value ... at FILE line N.` warning.
pub fn perl_uninit_warn(var: &str, op: &str, file: &str, line: u32) {
    eprintln!("Use of uninitialized value in {op} at {file} line {line}.");
    let _ = var;
}

// Regexes mirroring the perl patterns.

fn tagspec_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)^\s*\((.*?)\)(.*)$").unwrap())
}

fn nonspace_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)^(\S+)(.*)$").unwrap())
}

fn minver_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)^\s(\S+)(?:\s(\d+))?").unwrap())
}

fn wildcard_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\*@(.*)$").unwrap())
}
