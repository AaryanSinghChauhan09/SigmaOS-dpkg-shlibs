//! Port of `Dpkg::Shlibs::SymbolFile` — a symbols file (`debian/symbols`)
//! with objects, dependency templates, meta-fields, symbols and patterns.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::BufRead;
use std::rc::Rc;
use std::sync::OnceLock;

use regex::Regex;

use sigmaos_dpkg_architecture as arch;

use crate::objdump::Object as OdObject;
use crate::symbol::{self, SymRef};
use crate::{error, warning};

pub type ObjRef = Rc<RefCell<SymObject>>;

/// `$self->{objects}{$soname}` — per-soname symbol container.
#[derive(Debug, Default)]
pub struct SymObject {
    /// `syms` — raw symbol name → symbol (non-pattern entries).
    pub syms: HashMap<String, SymRef>,
    /// `fields` — capitalized meta-field name → value.
    pub fields: HashMap<String, String>,
    /// `patterns.aliases` — alias type → alias → pattern symbol.
    pub aliases: HashMap<String, HashMap<String, SymRef>>,
    /// `patterns.generic` — sequential generic patterns.
    pub generic: Vec<SymRef>,
    /// `deps` — dependency template lines.
    pub deps: Vec<String>,
    /// `minver_cache` — per-dep-id smallest-version cache.
    pub minver_cache: HashMap<u32, Option<String>>,
}

/// `Dpkg::Shlibs::SymbolFile`.
pub struct SymbolFile {
    /// `$self->{arch}`.
    pub arch: String,
    /// `$self->{file}` — file this symfile was loaded from.
    pub file: Option<String>,
    /// `objects` — soname → object (value may be "undef" from a merge).
    objects: HashMap<String, Option<ObjRef>>,
}

/// Parse state threaded through recursive `parse`/`load` calls.
struct ParseState {
    seen: HashMap<String, bool>,
    /// `${$state->{obj_ref}}` — current object name (perl scalar ref).
    obj_ref: Option<String>,
    base_symbol: Option<SymRef>,
    top: bool,
}

impl SymbolFile {
    /// `SymbolFile->new(%opts)` — `arch` defaults to host arch; `file`
    /// is loaded when it exists.
    pub fn new(arch_name: Option<String>, file: Option<String>) -> Self {
        let mut sf = SymbolFile {
            arch: arch_name.unwrap_or_else(arch::get_host_arch),
            file: None,
            objects: HashMap::new(),
        };
        sf.clear();
        if let Some(f) = file {
            if std::path::Path::new(&f).exists() {
                sf.load(&f);
            }
        }
        sf
    }

    /// `get_arch`.
    pub fn get_arch(&self) -> &str {
        &self.arch
    }

    /// `clear`.
    pub fn clear(&mut self) {
        self.objects.clear();
    }

    /// `clear_except(@ids)`.
    pub fn clear_except(&mut self, ids: &[String]) {
        let keep: std::collections::HashSet<&str> = ids.iter().map(|s| s.as_str()).collect();
        self.objects.retain(|k, _| keep.contains(k.as_str()));
    }

    /// `get_sonames` — object keys (unordered like perl `keys`).
    pub fn sonames(&self) -> Vec<String> {
        self.objects.keys().cloned().collect()
    }

    /// `is_empty`.
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    /// `has_object` — `exists` semantics (undef values count).
    pub fn has_object(&self, soname: &str) -> bool {
        self.objects.contains_key(soname)
    }

    /// `get_object` — name or shared object; `None` for missing/undef.
    pub fn get_object(&self, soname: &str) -> Option<ObjRef> {
        self.objects.get(soname).cloned().flatten()
    }

    /// `create_object($soname, @deps)`.
    pub fn create_object(&mut self, soname: &str, deps: &[String]) -> ObjRef {
        let obj = Rc::new(RefCell::new(SymObject {
            deps: deps.to_vec(),
            ..Default::default()
        }));
        self.objects.insert(soname.to_string(), Some(obj.clone()));
        obj
    }

    /// `get_symbols($soname)` — all symbols of one object, or of all
    /// objects when `soname` is `None`.
    pub fn symbols(&self, soname: Option<&str>) -> Vec<SymRef> {
        match soname {
            Some(name) => self
                .get_object(name)
                .map(|o| o.borrow().syms.values().cloned().collect())
                .unwrap_or_default(),
            None => {
                let mut out = Vec::new();
                for name in self.sonames() {
                    out.extend(self.symbols(Some(&name)));
                }
                out
            }
        }
    }

    /// `get_symbols` on an object ref directly.
    pub fn object_symbols(obj: &ObjRef) -> Vec<SymRef> {
        obj.borrow().syms.values().cloned().collect()
    }

    /// `get_patterns($soname)` — alias pattern values then generic list.
    pub fn patterns(&self, soname: Option<&str>) -> Vec<SymRef> {
        let collect = |obj: &ObjRef| -> Vec<SymRef> {
            let b = obj.borrow();
            let mut out = Vec::new();
            for alias in b.aliases.values() {
                out.extend(alias.values().cloned());
            }
            out.extend(b.generic.iter().cloned());
            out
        };
        match soname {
            Some(name) => self
                .get_object(name)
                .map(|o| collect(&o))
                .unwrap_or_default(),
            None => {
                let mut out = Vec::new();
                for name in self.sonames() {
                    if let Some(o) = self.get_object(&name) {
                        out.extend(collect(&o));
                    }
                }
                out
            }
        }
    }

    /// `get_dependencies($soname)`.
    pub fn dependencies(&self, soname: &str) -> Vec<String> {
        self.get_object(soname)
            .map(|o| o.borrow().deps.clone())
            .unwrap_or_default()
    }

    /// `get_dependency($soname, $dep_id)`.
    pub fn dependency(&self, soname: &str, dep_id: u32) -> Option<String> {
        self.get_object(soname)
            .and_then(|o| o.borrow().deps.get(dep_id as usize).cloned())
    }

    /// `get_field($soname, $name)`.
    pub fn field(&self, soname: &str, name: &str) -> Option<String> {
        self.get_object(soname)
            .and_then(|o| o.borrow().fields.get(name).cloned())
    }

    /// `create_symbol($spec, base => ..., dummy => ...)`.
    pub fn create_symbol(&self, spec: &str, base: Option<SymRef>, dummy: bool) -> Option<SymRef> {
        let symbol = base.unwrap_or_else(symbol::Symbol::new);
        let default_minver = if dummy { Some("0") } else { None };
        let ok = symbol.borrow_mut().parse_symbolspec(spec, default_minver);
        if ok {
            symbol::initialize(&symbol, &self.arch);
            return Some(symbol);
        }
        None
    }

    /// `add_symbol($symbol, $soname)` — 'pattern' or 'sym'.
    /// Returns the perl string result.
    pub fn add_symbol(&mut self, symbol: &SymRef, soname: &str) -> &'static str {
        // Perl autovivifies the object hash on first write.
        let obj = match self.objects.get(soname) {
            Some(Some(o)) => o.clone(),
            _ => {
                let o = Rc::new(RefCell::new(SymObject::default()));
                self.objects.insert(soname.to_string(), Some(o.clone()));
                o
            }
        };
        let mut b = obj.borrow_mut();
        if symbol.borrow().is_pattern() {
            let alias_type = symbol.borrow().alias_type();
            if !alias_type.is_empty() {
                b.aliases
                    .entry(alias_type)
                    .or_default()
                    .insert(symbol::get_symbolname(symbol), symbol.clone());
            } else {
                b.generic.push(symbol.clone());
            }
            "pattern"
        } else {
            b.minver_cache.clear();
            b.syms
                .insert(symbol::get_symbolname(symbol), symbol.clone());
            "sym"
        }
    }

    /// `merge_object_from_symfile($src, $objid)` — shares the object.
    pub fn merge_object_from_symfile(&mut self, src: &SymbolFile, objid: &str) {
        if !self.has_object(objid) {
            // perl stores $src->get_object($objid) which may be undef —
            // `exists` stays true, value undef.
            let obj = src.get_object(objid);
            self.objects.insert(objid.to_string(), obj);
        } else {
            warning(&format!(
                "tried to merge the same object ({objid}) twice in a symfile"
            ));
        }
    }

    /// `load($file)` — text parse of a symbols file (with `-` = stdin).
    pub fn load(&mut self, file: &str) {
        if file == "-" {
            let stdin = std::io::stdin();
            let lock = stdin.lock();
            self.parse_boxed(Box::new(lock), "<standard input>");
            return;
        }
        // Dpkg::Compression::FileHandle — plain read here; compressed
        // inputs are handled by callers passing decompressed streams in
        // practice (tools pass plain files).
        match std::fs::File::open(file) {
            Ok(f) => {
                let reader = std::io::BufReader::new(f);
                self.parse_boxed(Box::new(reader), file);
            }
            Err(e) => {
                crate::set_errno(&e);
                crate::syserr(&format!("cannot read {file}"));
            }
        }
    }

    /// `parse($fh, $file, %opts)` — the line-oriented symbols parser.
    pub fn parse_boxed(&mut self, fh: Box<dyn BufRead>, file: &str) {
        let mut state = ParseState {
            seen: HashMap::new(),
            obj_ref: None,
            base_symbol: None,
            top: true,
        };
        self.parse_inner(fh, file, &mut state);
    }

    fn parse_inner(&mut self, fh: Box<dyn BufRead>, file: &str, state: &mut ParseState) {
        if state.seen.contains_key(file) {
            return; // Avoid include loops
        }
        if state.top {
            self.file = Some(file.to_string());
            state.top = false;
        }
        state.seen.insert(file.to_string(), true);

        let sym_re = sym_line_re();
        let include_re = include_re();
        let dep_re = dep_line_re();
        let field_re = field_line_re();
        let header_re = header_re();
        let comment_re = comment_re();

        let mut lineno: u64 = 0;
        for line in fh.lines() {
            let line = match line {
                Ok(l) => l,
                Err(_) => break,
            };
            lineno += 1;
            // chomp — lines() already strips \n; perl chomp leaves \r.
            let line = line
                .strip_suffix('\r')
                .map(|s| s.to_string())
                .unwrap_or(line);

            if let Some(c) = sym_re.captures(&line) {
                // (?:\s+|#(?:DEPRECATED|MISSING): ([^#]+)#\s*)(.*)
                let deprecated = c.get(1).map(|m| m.as_str().to_string());
                let spec = c.get(2).map(|m| m.as_str()).unwrap_or("").to_string();
                let objname = state.obj_ref.clone();
                let Some(objname) = objname else {
                    error(&format!(
                        "symbol information must be preceded by a header (file {file}, line {lineno})"
                    ));
                };
                // _new_symbol(base, deprecated => $deprecated)
                let base = state.base_symbol.clone();
                let sym = match base {
                    Some(b) => {
                        let nb = b.borrow().clone_deep(None);
                        nb.borrow_mut().deprecated = deprecated.clone();
                        nb
                    }
                    None => {
                        let s = symbol::Symbol::new();
                        s.borrow_mut().deprecated = deprecated.clone();
                        s
                    }
                };
                if let Some(created) = self.create_symbol(&spec, Some(sym), false) {
                    self.add_symbol(&created, &objname);
                } else {
                    warning(&format!("failed to parse line in {file}: {line}"));
                }
            } else if let Some(c) = include_re.captures(&line) {
                let tagspec = c.get(1).map(|m| m.as_str());
                let filename = c.get(2).map(|m| m.as_str()).unwrap_or("");
                let mut new_base: Option<SymRef> = None;
                if let Some(ts) = tagspec {
                    // _new_symbol(old_base)->parse_tagspec($tagspec)
                    let nb = match &state.base_symbol {
                        Some(b) => b.borrow().clone_deep(None),
                        None => symbol::Symbol::new(),
                    };
                    nb.borrow_mut().parse_tagspec(ts);
                    new_base = Some(nb);
                }
                let old_base = std::mem::replace(&mut state.base_symbol, new_base);
                // $dir =~ s{[^/]+$}{} — strip basename from current file
                let mut dir = file.to_string();
                if let Some(pos) = dir.rfind('/') {
                    dir.truncate(pos + 1);
                } else {
                    dir.clear();
                }
                let incpath = format!("{dir}{filename}");
                // Recursive load shares %opts → same state.
                let sub = std::fs::File::open(&incpath)
                    .map(|f| Box::new(std::io::BufReader::new(f)) as Box<dyn BufRead>);
                match sub {
                    Ok(reader) => self.parse_inner(reader, &incpath, state),
                    Err(_) => {
                        // perl: load() → open fails → syserr cannot read
                        crate::syserr(&format!("cannot read {incpath}"));
                    }
                }
                state.base_symbol = old_base;
            } else if comment_re.is_match(&line) {
                // Skip comments and empty lines.
            } else if let Some(c) = dep_re.captures(&line) {
                // Alternative dependency template
                if let Some(objname) = &state.obj_ref {
                    if let Some(Some(o)) = self.objects.get_mut(objname) {
                        o.borrow_mut().deps.push(c[1].to_string());
                    }
                }
            } else if let Some(c) = field_re.captures(&line) {
                // Add meta-fields
                let fname = field_capitalize(&c[1]);
                let value = c[2].to_string();
                if let Some(objname) = &state.obj_ref {
                    let key = objname.clone();
                    let obj = match self.objects.get_mut(&key) {
                        Some(Some(o)) => o.clone(),
                        _ => {
                            let o = Rc::new(RefCell::new(SymObject::default()));
                            self.objects.insert(key.clone(), Some(o.clone()));
                            o
                        }
                    };
                    obj.borrow_mut().fields.insert(fname, value);
                }
            } else if let Some(c) = header_re.captures(&line) {
                // New object and dependency template
                let soname = c[1].to_string();
                let dep = c[2].to_string();
                state.obj_ref = Some(soname.clone());
                if self.objects.contains_key(&soname) {
                    // Update/override infos only
                    if let Some(Some(o)) = self.objects.get_mut(&soname) {
                        o.borrow_mut().deps = vec![dep];
                    }
                } else {
                    self.create_object(&soname, &[dep]);
                }
            } else {
                warning(&format!("failed to parse a line in {file}: {line}"));
            }
        }
        state.seen.remove(file);
    }

    /// `output($fh, %opts)` — returns the rendered text (perl also
    /// prints to `$fh` when given; callers use the return value).
    pub fn output(
        &self,
        template_mode: bool,
        with_deprecated: bool,
        with_pattern_matches: bool,
        package: Option<&str>,
    ) -> String {
        let mut res = String::new();
        let mut sonames = self.sonames();
        sonames.sort();
        for soname in sonames {
            let deps = self.dependencies(&soname);
            let mut it = deps.into_iter();
            // shift @deps — undef when empty (warns in perl output).
            let dep_first = match it.next() {
                Some(d) => subst_package(&d, package, template_mode),
                None => {
                    symbol::perl_uninit_warn(
                        "dep_first",
                        "concatenation (.) or string",
                        "SymbolFile.pm",
                        308,
                    );
                    String::new()
                }
            };
            res.push_str(&format!("{soname} {dep_first}\n"));
            for dep_next in it {
                let d = subst_package(&dep_next, package, template_mode);
                res.push_str(&format!("| {d}\n"));
            }
            // Meta-fields sorted by capitalized name.
            let mut fields: Vec<(String, String)> = self
                .get_object(&soname)
                .map(|o| {
                    o.borrow()
                        .fields
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                })
                .unwrap_or_default();
            fields.sort_by(|a, b| a.0.cmp(&b.0));
            for (field, value) in fields {
                let v = subst_package(&value, package, template_mode);
                res.push_str(&format!("* {field}: {v}\n"));
            }

            // Symbols: template mode excludes patterns but includes them
            // separately; non-template dumps everything.
            let mut syms: Vec<SymRef> = Vec::new();
            if let Some(obj) = self.get_object(&soname) {
                let b = obj.borrow();
                if template_mode {
                    syms.extend(
                        b.syms
                            .values()
                            .filter(|s| !s.borrow().is_pattern())
                            .cloned(),
                    );
                    syms.extend(b.generic.iter().cloned());
                    for alias in b.aliases.values() {
                        syms.extend(alias.values().cloned());
                    }
                } else {
                    syms.extend(b.syms.values().cloned());
                }
            }
            syms.sort_by_key(symbol::get_symboltempl);
            for sym in syms {
                let deprecated = symbol::get_deprecated(&sym);
                if deprecated.is_some() && !with_deprecated {
                    continue;
                }
                if !template_mode && !symbol::arch_is_concerned(&sym, &self.arch) {
                    continue;
                }
                res.push_str(&symbol::get_symbolspec(&sym, template_mode));
                res.push('\n');
                if with_pattern_matches && symbol::is_pattern(&sym) {
                    let mut matches = symbol::get_pattern_matches(&sym);
                    matches.sort_by(|a, b| {
                        symbol::get_symboltempl(a).cmp(&symbol::get_symboltempl(b))
                    });
                    for m in matches {
                        res.push_str("#MATCH:");
                        res.push_str(&symbol::get_symbolspec(&m, false));
                        res.push('\n');
                    }
                }
            }
        }
        res
    }

    /// `find_matching_pattern($refsym, $sonames, $inc_deprecated)`.
    /// Returns `(pattern, soname)` like perl wantarray, or just pattern.
    pub fn find_matching_pattern(
        &self,
        refsym: &SymRef,
        sonames: &[String],
        inc_deprecated: bool,
    ) -> Option<(SymRef, String)> {
        let name = symbol::get_symbolname(refsym);
        let pattern_ok = |p: &SymRef| -> bool {
            let b = p.borrow();
            (inc_deprecated || b.deprecated.is_none()) && b.arch_is_concerned(Some(&self.arch))
        };
        for soname in sonames {
            let Some(obj) = self.get_object(soname) else {
                continue;
            };
            let mut pattern: Option<SymRef> = None;
            {
                let b = obj.borrow();
                // Alias patterns, in ALIAS_TYPES preference order.
                for atype in symbol::ALIAS_TYPES {
                    if let Some(aliases) = b.aliases.get(atype) {
                        if !aliases.is_empty() {
                            // converter = first alias pattern (perl hash
                            // order — any works, conversion is per-type)
                            if let Some(converter) = aliases.values().next() {
                                if let Some(alias) =
                                    symbol::convert_to_alias(converter, &name, None)
                                {
                                    if let Some(p) = aliases.get(&alias) {
                                        if pattern_ok(p) {
                                            pattern = Some(p.clone());
                                            break;
                                        }
                                        pattern = None;
                                    }
                                }
                            }
                        }
                    }
                }
                if pattern.is_none() {
                    for p in &b.generic {
                        if pattern_ok(p) && symbol::matches_rawname(p, &name) {
                            pattern = Some(p.clone());
                            break;
                        }
                    }
                }
            }
            if let Some(p) = pattern {
                return Some((p, soname.clone()));
            }
        }
        None
    }

    /// `find_matching_pattern` accepting a raw name string too.
    pub fn find_matching_pattern_name(
        &self,
        name: &str,
        sonames: &[String],
        inc_deprecated: bool,
    ) -> Option<(SymRef, String)> {
        // perl accepts a string refsym — wrap in a dummy symbol.
        let dummy = self.create_symbol(name, None, true);
        match dummy {
            Some(d) => self.find_matching_pattern(&d, sonames, inc_deprecated),
            None => None,
        }
    }

    /// `merge_symbols($object, $minver)` — merge objdump dynamic symbols.
    pub fn merge_symbols(&mut self, object: &OdObject, minver: &str) {
        let soname = object.soname.clone();
        if soname.is_empty() {
            error("cannot merge symbols from objects without SONAME");
        }

        // Allow-Internal-Symbol-Groups / deprecated Ignore-Blacklist-Groups.
        let mut include_groups: Vec<String> = Vec::new();
        let groups = match self.field(&soname, "Allow-Internal-Symbol-Groups") {
            Some(g) => Some(g),
            None => {
                if let Some(g) = self.field(&soname, "Ignore-Blacklist-Groups") {
                    crate::perl_warn(
                        "symbols file field \"Ignore-Blacklist-Groups\" is deprecated, use \"Allow-Internal-Symbol-Groups\" instead",
                        "/usr/share/perl5/Dpkg/Shlibs/SymbolFile.pm",
                        424,
                    );
                    Some(g)
                } else {
                    None
                }
            }
        };
        if let Some(g) = groups {
            // split ' ' — perl ' ' special split: whitespace runs, no
            // leading empty field.
            include_groups = g.split_whitespace().map(|s| s.to_string()).collect();
        }

        // Collect exported dynamic symbols keyed by name@version.
        let mut dynsyms: HashMap<String, crate::objdump::DynSymbol> = HashMap::new();
        for sym in object.exported_dynamic_symbols() {
            // `$sym->{version} ? $sym->{version} : 'Base'` — falsy → Base.
            let ver = if sym.version.is_empty() || sym.version == "0" {
                "Base"
            } else {
                &sym.version
            };
            let name = format!("{}@{}", sym.name, ver);
            // lookup_symbol($name, $soname) — non-deprecated only.
            let symobj = self.lookup_symbol_name(&name, std::slice::from_ref(&soname), false);
            if symbol_is_internal(&sym.name, &include_groups) {
                match symobj {
                    None => continue,
                    Some(so) => {
                        if symbol::has_tag(&so, "allow-internal") {
                            // Allow the symbol.
                        } else if symbol::has_tag(&so, "ignore-blacklist") {
                            crate::perl_warn(
                                "symbol tag \"ignore-blacklist\" is deprecated, use \"allow-internal\" instead",
                                "/usr/share/perl5/Dpkg/Shlibs/SymbolFile.pm",
                                445,
                            );
                        } else {
                            continue;
                        }
                    }
                }
            }
            dynsyms.insert(name, sym.clone());
        }

        if !self.has_object(&soname) {
            self.create_object(&soname, &[String::new()]);
        }
        // Ensure object exists as a real ObjRef for mutation.
        if self.get_object(&soname).is_none() {
            self.create_object(&soname, &[String::new()]);
        }
        let obj = self.get_object(&soname).unwrap();
        obj.borrow_mut().minver_cache.clear();

        let names: Vec<String> = dynsyms.keys().cloned().collect();
        for name in names {
            // lookup_symbol($name, $obj, 1) — within this object, incl
            // deprecated.
            let found = {
                let b = obj.borrow();
                b.syms.get(&name).cloned()
            };
            if let Some(sym) = found {
                symbol::mark_found(&sym, minver, &self.arch);
            } else {
                let sonames = vec![soname.clone()];
                if let Some((pattern, _)) = self.find_matching_pattern_name(&name, &sonames, true) {
                    symbol::mark_found(&pattern, minver, &self.arch);
                    if let Some(m) = symbol::create_pattern_match(&pattern, Some(name.clone())) {
                        self.add_symbol(&m, &soname);
                    }
                } else {
                    let s = symbol::sym_with(&name, minver);
                    self.add_symbol(&s, &soname);
                }
            }
        }

        // Symbols not found in the library → mark_not_found.
        let all_syms = Self::object_symbols(&obj);
        for sym in all_syms {
            let sname = symbol::get_symbolname(&sym);
            if !dynsyms.contains_key(&sname) {
                symbol::mark_not_found(&sym, minver, &self.arch);
            }
        }

        // Deprecate patterns which didn't match anything.
        let pats = {
            let b = obj.borrow();
            let mut v: Vec<SymRef> = Vec::new();
            for alias in b.aliases.values() {
                v.extend(alias.values().cloned());
            }
            v.extend(b.generic.iter().cloned());
            v
        };
        for p in pats {
            if symbol::get_pattern_matches(&p).is_empty() {
                symbol::mark_not_found(&p, minver, &self.arch);
            }
        }
    }

    /// `lookup_symbol($refsym, $sonames, $inc_deprecated)`.
    /// `refsym` may be a SymRef or a plain name.
    pub fn lookup_symbol(&self, refsym: &SymRef, sonames: &[String], inc: bool) -> Option<SymRef> {
        let name = symbol::get_symbolname(refsym);
        self.lookup_symbol_name(&name, sonames, inc)
    }

    fn lookup_symbol_name(
        &self,
        name: &str,
        sonames: &[String],
        inc_deprecated: bool,
    ) -> Option<SymRef> {
        for so in sonames {
            if let Some(obj) = self.get_object(so) {
                let sym = obj.borrow().syms.get(name).cloned();
                if let Some(s) = sym {
                    if inc_deprecated || symbol::get_deprecated(&s).is_none() {
                        return Some(s);
                    }
                }
            }
        }
        None
    }

    /// `lookup_symbol` in list context — returns `(symbol, soname)` for
    /// the first matching soname, skipping deprecated symbols.
    pub fn lookup_symbol_with_soname(
        &self,
        name: &str,
        sonames: &[String],
    ) -> Option<(SymRef, String)> {
        for so in sonames {
            if let Some(obj) = self.get_object(so) {
                let sym = obj.borrow().syms.get(name).cloned();
                if let Some(s) = sym {
                    let not_deprecated = symbol::get_deprecated(&s)
                        .as_deref()
                        .map(|d| d.is_empty())
                        .unwrap_or(true);
                    if not_deprecated {
                        return Some((s, so.clone()));
                    }
                }
            }
        }
        None
    }

    /// `lookup_pattern($refpat, $sonames, $inc_deprecated)`.
    pub fn lookup_pattern(
        &self,
        refpat: &SymRef,
        sonames: &[String],
        inc_deprecated: bool,
    ) -> Option<SymRef> {
        if !symbol::is_pattern(refpat) {
            return None;
        }
        let alias_type = symbol::get_alias_type(refpat);
        let pat_name = symbol::get_symbolname(refpat);
        let ptype = symbol::get_pattern_type(refpat);
        for soname in sonames {
            let Some(obj) = self.get_object(soname) else {
                continue;
            };
            let b = obj.borrow();
            let pat: Option<SymRef> = if !alias_type.is_empty() {
                b.aliases
                    .get(&alias_type)
                    .and_then(|m| m.get(&pat_name).cloned())
            } else if ptype == "generic" {
                b.generic
                    .iter()
                    .find(|p| {
                        (inc_deprecated || symbol::get_deprecated(p).is_none())
                            && symbol::equals(p, refpat, false, true)
                    })
                    .cloned()
            } else {
                None
            };
            drop(b);
            if let Some(p) = pat {
                if inc_deprecated || symbol::get_deprecated(&p).is_none() {
                    return Some(p);
                }
            }
        }
        None
    }

    /// `lookup_pattern` accepting a pattern spec string (dummy symbol).
    pub fn lookup_pattern_spec(
        &self,
        spec: &str,
        sonames: &[String],
        inc_deprecated: bool,
    ) -> Option<SymRef> {
        let dummy = self.create_symbol(spec, None, true);
        match dummy {
            Some(d) if symbol::is_pattern(&d) => self.lookup_pattern(&d, sonames, inc_deprecated),
            _ => None,
        }
    }

    /// `get_symbol_object($refsym, $soname)` — symbol or pattern.
    pub fn get_symbol_object(&self, refsym: &SymRef, soname: &str) -> Option<SymRef> {
        let sonames = vec![soname.to_string()];
        self.lookup_symbol(refsym, &sonames, true)
            .or_else(|| self.lookup_pattern(refsym, &sonames, true))
    }

    /// `get_smallest_version($soname, $dep_id)`.
    pub fn smallest_version(&self, soname: &str, dep_id: u32) -> Option<String> {
        let obj = self.get_object(soname)?;
        {
            let b = obj.borrow();
            if let Some(v) = b.minver_cache.get(&dep_id) {
                return v.clone();
            }
        }
        let mut minver: Option<String> = None;
        for sym in Self::object_symbols(&obj) {
            let sid = symbol::get_dep_id(&sym);
            let sid_num: u64 = sid.trim().parse().unwrap_or(0);
            if sid_num != dep_id as u64 {
                continue;
            }
            let mv = symbol::get_minver(&sym).unwrap_or_default();
            match &minver {
                None => minver = Some(mv),
                Some(cur) => {
                    if crate::version_compare(&mv, cur) == std::cmp::Ordering::Less {
                        minver = Some(mv);
                    }
                }
            }
        }
        obj.borrow_mut().minver_cache.insert(dep_id, minver.clone());
        minver
    }

    /// `get_new_symbols($ref, with_optional)` — list of (symbol, soname).
    pub fn new_symbols(&self, refr: &SymbolFile, with_optional: bool) -> Vec<(SymRef, String)> {
        let arch_name = self.arch.clone();
        let mut res = Vec::new();
        for soname in self.sonames() {
            if !refr.has_object(&soname) {
                continue;
            }
            // Raw symbols first.
            for sym in self.symbols(Some(&soname)) {
                if !with_optional && symbol::is_optional(&sym) {
                    continue;
                }
                if !symbol::is_legitimate(&sym, &arch_name) {
                    continue;
                }
                let sonames = vec![soname.clone()];
                let isnew = match refr.lookup_symbol(&sym, &sonames, true) {
                    Some(refsym) => !symbol::is_legitimate(&refsym, &arch_name),
                    None => {
                        let pat = symbol::get_pattern(&sym);
                        let pat_in_ref = pat
                            .as_ref()
                            .map(|p| refr.lookup_pattern(p, &sonames, true).is_some())
                            .unwrap_or(false);
                        let found = refr.find_matching_pattern(&sym, &sonames, true);
                        !(pat_in_ref || found.is_some())
                    }
                };
                if isnew {
                    res.push((sym, soname.clone()));
                }
            }
            // Then patterns.
            for p in self.patterns(Some(&soname)) {
                if !with_optional && symbol::is_optional(&p) {
                    continue;
                }
                if !symbol::is_legitimate(&p, &arch_name) {
                    continue;
                }
                let sonames = vec![soname.clone()];
                let refpat = refr.lookup_pattern(&p, &sonames, false);
                let isnew = match refpat {
                    None => true,
                    Some(rp) => !symbol::is_legitimate(&rp, &arch_name),
                };
                if isnew {
                    res.push((p, soname.clone()));
                }
            }
        }
        res
    }

    /// `get_lost_symbols($ref)` = `$ref->get_new_symbols($self)`.
    pub fn lost_symbols(&self, refr: &SymbolFile) -> Vec<(SymRef, String)> {
        refr.new_symbols(self, false)
    }

    /// `get_new_libs($ref)` — sonames present here but not in ref.
    pub fn new_libs(&self, refr: &SymbolFile) -> Vec<String> {
        self.sonames()
            .into_iter()
            .filter(|s| !refr.has_object(s))
            .collect()
    }

    /// `get_lost_libs($ref)`.
    pub fn lost_libs(&self, refr: &SymbolFile) -> Vec<String> {
        refr.new_libs(self)
    }
}

/// `symbol_is_internal($symbol, \%include_groups)`.
fn symbol_is_internal(symbol_name: &str, include_groups: &[String]) -> bool {
    if internal_symbol(symbol_name) {
        return true;
    }
    // ARM Embedded ABI namespace — unless 'aeabi' group allowed.
    if !include_groups.iter().any(|g| g == "aeabi") && symbol_name.starts_with("__aeabi_") {
        return true;
    }
    // GNU OpenMP critical user namespace — unless 'gomp' allowed.
    if !include_groups.iter().any(|g| g == "gomp")
        && symbol_name.starts_with(".gomp_critical_user_")
    {
        return true;
    }
    false
}

fn internal_symbol(name: &str) -> bool {
    static NAMES: OnceLock<std::collections::HashSet<&'static str>> = OnceLock::new();
    let names = NAMES.get_or_init(|| {
        let mut s = std::collections::HashSet::new();
        for n in [
            "__bss_end__",
            "__bss_end",
            "_bss_end__",
            "__bss_start",
            "__bss_start__",
            "__data_start",
            "__do_global_ctors_aux",
            "__do_global_dtors_aux",
            "__do_jv_register_classes",
            "_DYNAMIC",
            "_edata",
            "_end",
            "__end__",
            "__exidx_end",
            "__exidx_start",
            "_fbss",
            "_fdata",
            "_fini",
            "_ftext",
            "_GLOBAL_OFFSET_TABLE_",
            "__gmon_start__",
            "__gnu_local_gp",
            "_gp",
            "_init",
            "_PROCEDURE_LINKAGE_TABLE_",
            "_SDA2_BASE_",
            "_SDA_BASE_",
        ] {
            s.insert(n);
        }
        s
    });
    if names.contains(name) {
        return true;
    }
    // powerpc _restfpr_N / _restfpr_N_x / _restgpr_N / _restgpr_N_x /
    // _savefpr_N / _savegpr_N for N in 14..=31
    for (pre, suf) in [
        ("_restfpr_", ""),
        ("_restfpr_", "_x"),
        ("_restgpr_", ""),
        ("_restgpr_", "_x"),
        ("_savefpr_", ""),
        ("_savegpr_", ""),
    ] {
        if let Some(rest) = name.strip_prefix(pre) {
            if let Some(num) = rest.strip_suffix(suf) {
                if let Ok(n) = num.parse::<u32>() {
                    if (14..=31).contains(&n) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// `field_capitalize($field)` — lc, known-field lookup skipped (generic
/// ucfirst-per-dash form covers the fields symbols files use).
fn field_capitalize(field: &str) -> String {
    let lc = field.to_lowercase();
    lc.split('-')
        .map(|w| {
            let mut c = w.chars();
            match c.next() {
                Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

fn subst_package(s: &str, package: Option<&str>, template_mode: bool) -> String {
    match (package, template_mode) {
        (Some(p), false) => s.replace("#PACKAGE#", p),
        _ => s.to_string(),
    }
}

// Line regexes for the symbols-file parser.

fn sym_line_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"^(?:\s+|#(?:DEPRECATED|MISSING): ([^#]+)#\s*)(.*)"#).unwrap())
}

fn include_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"^(\(.*\))?#include\s+"([^"]+)""#).unwrap())
}

fn dep_line_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\|\s*(.*)$").unwrap())
}

fn field_line_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\*\s*([^:]+):\s*(.*\S)\s*$").unwrap())
}

fn header_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(\S+)\s+(.*)$").unwrap())
}

fn comment_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^#|^$").unwrap())
}
