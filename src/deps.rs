//! SigmaOS port of `Dpkg::Deps` (+ `Dpkg::Deps::{Simple,Multiple,AND,OR,Union}`)
//! and the `Dpkg::Version` relation helpers used by `dpkg-shlibdeps`.
//!
//! Only the surface needed by the shlibs tool family is implemented:
//! parsing (`deps_parse`/`deps_concat`), iteration (`deps_iterate`),
//! ordering (`deps_compare`/`sort`), stringification (`output`), and
//! restriction evaluation (`arch_is_concerned`, `reduce_arch`,
//! `profile_is_concerned`, `reduce_profiles`). Implication evaluation
//! (`implies`, `simplify_deps`, `Dpkg::Deps::KnownFacts`) is not needed
//! by `dpkg-shlibdeps` and is intentionally omitted.

#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::sync::OnceLock;

use regex::Regex;
use sigmaos_dpkg::control::DebianVersion;
use sigmaos_dpkg_architecture as arch;

use crate::{error, warning, warningf};

// ── relations (Dpkg::Version REL_* constants) ──────────────────────────

/// Normalized version relation, one of `<<`, `<=`, `=`, `>=`, `>>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rel {
    Lt, // <<
    Le, // <=
    Eq, // =
    Ge, // >=
    Gt, // >>
}

impl Rel {
    pub fn as_str(self) -> &'static str {
        match self {
            Rel::Lt => "<<",
            Rel::Le => "<=",
            Rel::Eq => "=",
            Rel::Ge => ">=",
            Rel::Gt => ">>",
        }
    }

    /// `version_normalize_relation($rel_string)` — canonicalizes the
    /// operator; `>`/`<` warn as deprecated aliases of `>=`/`<=`.
    pub fn normalize(s: &str) -> Option<Rel> {
        match s {
            ">>" | "gt" => Some(Rel::Gt),
            ">=" | "ge" => Some(Rel::Ge),
            "=" | "eq" => Some(Rel::Eq),
            "<=" | "le" => Some(Rel::Le),
            "<<" | "lt" => Some(Rel::Lt),
            ">" => {
                warningf(
                    "relation %s is deprecated: use %s or %s",
                    &[">", ">>", ">="],
                );
                Some(Rel::Ge)
            }
            "<" => {
                warningf(
                    "relation %s is deprecated: use %s or %s",
                    &["<", "<<", "<="],
                );
                Some(Rel::Le)
            }
            _ => None,
        }
    }

    /// `version_compare_relation($a, $op, $b)`.
    pub fn satisfied_by(self, a: &str, b: &str) -> bool {
        match self {
            Rel::Gt => version_compare(a, b) == Ordering::Greater,
            Rel::Ge => version_compare(a, b) != Ordering::Less,
            Rel::Eq => version_compare(a, b) == Ordering::Equal,
            Rel::Le => version_compare(a, b) != Ordering::Greater,
            Rel::Lt => version_compare(a, b) == Ordering::Less,
        }
    }
}

/// Ordering rank used by `deps_compare` (undef < >= < >> < = < <= < <<).
fn relation_rank(r: Option<Rel>) -> u8 {
    match r {
        None => 0,
        Some(Rel::Ge) => 1,
        Some(Rel::Gt) => 2,
        Some(Rel::Eq) => 3,
        Some(Rel::Lt) => 4,
        Some(Rel::Le) => 5,
    }
}

// ── version comparison ─────────────────────────────────────────────────

/// `version_compare($a, $b)` — compares Debian versions; dies (via
/// `error()`) with `%s is not a valid version` on unparseable input.
pub fn version_compare(a: &str, b: &str) -> Ordering {
    let va =
        DebianVersion::parse(a).unwrap_or_else(|_| error(&format!("{a} is not a valid version")));
    let vb =
        DebianVersion::parse(b).unwrap_or_else(|_| error(&format!("{b} is not a valid version")));
    va.cmp(&vb)
}

// ── dependency objects ─────────────────────────────────────────────────

/// `Dpkg::Deps::Simple` — a single `pkg[:qual] [(rel ver)] [[arches]] [<restr>]`.
#[derive(Debug, Clone)]
pub struct SimpleDep {
    pub package: Option<String>,
    pub relation: Option<Rel>,
    /// Version token as written; `as_string` round-trips it for all
    /// inputs the parser accepts.
    pub version: Option<String>,
    /// `[arch ...]` restriction list, `!`-prefixed entries allowed.
    pub arches: Option<Vec<String>>,
    /// `:native`/`:any`/`:<arch>` qualifier.
    pub archqual: Option<String>,
    /// `<...>` build-profile restriction formula (DNF conjuncts).
    pub restrictions: Option<Vec<Vec<String>>>,
}

impl SimpleDep {
    fn new() -> Self {
        Self {
            package: None,
            relation: None,
            version: None,
            arches: None,
            archqual: None,
            restrictions: None,
        }
    }

    /// `is_empty` — no package name.
    pub fn is_empty(&self) -> bool {
        self.package.is_none()
    }

    /// `output()`/`"$dep"` — canonical string form.
    pub fn output(&self) -> String {
        let mut res = self.package.clone().unwrap_or_default();
        if let Some(q) = &self.archqual {
            res.push(':');
            res.push_str(q);
        }
        if let Some(r) = self.relation {
            res.push_str(" (");
            res.push_str(r.as_str());
            res.push(' ');
            res.push_str(self.version.as_deref().unwrap_or(""));
            res.push(')');
        }
        if let Some(arches) = &self.arches {
            res.push_str(" [");
            res.push_str(&arches.join(" "));
            res.push(']');
        }
        if let Some(restr) = &self.restrictions {
            for list in restr {
                res.push_str(" <");
                res.push_str(&list.join(" "));
                res.push('>');
            }
        }
        res
    }

    /// `arch_is_concerned($host_arch)`.
    pub fn arch_is_concerned(&self, host_arch: &str) -> bool {
        if self.package.is_none() {
            return false;
        }
        match &self.arches {
            None => true,
            Some(a) => arch::arch_is_concerned(host_arch, a),
        }
    }

    /// `reduce_arch($host_arch)` — clears arches or resets the dep.
    pub fn reduce_arch(&mut self, host_arch: &str) {
        if !self.arch_is_concerned(host_arch) {
            *self = Self::new();
        } else {
            self.arches = None;
        }
    }

    /// `profile_is_concerned($build_profiles)`.
    pub fn profile_is_concerned(&self, build_profiles: &[String]) -> bool {
        if self.package.is_none() {
            return false;
        }
        match &self.restrictions {
            None => true,
            Some(f) => evaluate_restriction_formula(f, build_profiles),
        }
    }

    /// `reduce_profiles($build_profiles)`.
    pub fn reduce_profiles(&mut self, build_profiles: &[String]) {
        if !self.profile_is_concerned(build_profiles) {
            *self = Self::new();
        } else {
            self.restrictions = None;
        }
    }
}

/// `Dpkg::Deps::Multiple` base — AND/OR/Union all share `list` + `sort`.
#[derive(Debug, Clone)]
pub enum Dep {
    Simple(SimpleDep),
    And(Vec<Dep>),
    Or(Vec<Dep>),
    Union(Vec<Dep>),
}

impl Dep {
    /// `get_deps()` — Simple returns itself (as a 1-element view in
    /// iteration helpers); multiples return non-empty children.
    pub fn children(&self) -> Vec<&Dep> {
        match self {
            Dep::Simple(_) => vec![self],
            Dep::And(l) | Dep::Or(l) | Dep::Union(l) => {
                l.iter().filter(|d| !d.is_empty()).collect()
            }
        }
    }

    /// `is_empty()`.
    pub fn is_empty(&self) -> bool {
        match self {
            Dep::Simple(s) => s.is_empty(),
            Dep::And(l) | Dep::Or(l) | Dep::Union(l) => l.is_empty(),
        }
    }

    /// `output()`/`"$dep"`.
    pub fn output(&self) -> String {
        match self {
            Dep::Simple(s) => s.output(),
            Dep::And(l) => l
                .iter()
                .filter(|d| !d.is_empty())
                .map(|d| d.output())
                .collect::<Vec<_>>()
                .join(", "),
            Dep::Or(l) => l
                .iter()
                .filter(|d| !d.is_empty())
                .map(|d| d.output())
                .collect::<Vec<_>>()
                .join(" | "),
            Dep::Union(l) => l
                .iter()
                .filter(|d| !d.is_empty())
                .map(|d| d.output())
                .collect::<Vec<_>>()
                .join(", "),
        }
    }

    /// `sort()` — multiples sort children via `deps_compare`; Simple is
    /// a no-op (perl Dpkg::Deps::Simple::sort).
    pub fn sort(&mut self) {
        match self {
            Dep::Simple(_) => {}
            Dep::And(l) | Dep::Or(l) | Dep::Union(l) => {
                l.sort_by(deps_compare);
            }
        }
    }

    /// `arch_is_concerned` — AND/OR/Union: any child concerned.
    pub fn arch_is_concerned(&self, host_arch: &str) -> bool {
        match self {
            Dep::Simple(s) => s.arch_is_concerned(host_arch),
            Dep::And(l) | Dep::Or(l) | Dep::Union(l) => {
                l.iter().any(|d| d.arch_is_concerned(host_arch))
            }
        }
    }

    /// `reduce_arch` — children reduced then non-concerned removed.
    pub fn reduce_arch(&mut self, host_arch: &str) {
        match self {
            Dep::Simple(s) => s.reduce_arch(host_arch),
            Dep::And(l) | Dep::Or(l) | Dep::Union(l) => {
                for d in l.iter_mut() {
                    d.reduce_arch(host_arch);
                }
                l.retain(|d| d.arch_is_concerned(host_arch));
            }
        }
    }

    /// `profile_is_concerned` — any child concerned.
    pub fn profile_is_concerned(&self, build_profiles: &[String]) -> bool {
        match self {
            Dep::Simple(s) => s.profile_is_concerned(build_profiles),
            Dep::And(l) | Dep::Or(l) | Dep::Union(l) => {
                l.iter().any(|d| d.profile_is_concerned(build_profiles))
            }
        }
    }

    /// `reduce_profiles` — children reduced then non-concerned removed.
    pub fn reduce_profiles(&mut self, build_profiles: &[String]) {
        match self {
            Dep::Simple(s) => s.reduce_profiles(build_profiles),
            Dep::And(l) | Dep::Or(l) | Dep::Union(l) => {
                for d in l.iter_mut() {
                    d.reduce_profiles(build_profiles);
                }
                l.retain(|d| d.profile_is_concerned(build_profiles));
            }
        }
    }

    /// `add($dep)` — append a child (Multiple only; Simple ignores).
    pub fn add(&mut self, dep: Dep) {
        match self {
            Dep::And(l) | Dep::Or(l) | Dep::Union(l) => l.push(dep),
            Dep::Simple(_) => {}
        }
    }
}

/// `deps_iterate($deps, $cb)` — depth-first visit of every SimpleDep;
/// the callback returns false to stop early (result propagated).
pub fn deps_iterate<F: FnMut(&SimpleDep) -> bool>(deps: &Dep, cb: &mut F) -> bool {
    match deps {
        Dep::Simple(s) => cb(s),
        Dep::And(l) | Dep::Or(l) | Dep::Union(l) => {
            for d in l.iter().filter(|d| !d.is_empty()) {
                if !deps_iterate(d, cb) {
                    return false;
                }
            }
            true
        }
    }
}

/// Depth-first collect of every `SimpleDep` (perl `deps_iterate` gather
/// used by `deps_compare`).
fn collect_simples<'a>(deps: &'a Dep, out: &mut Vec<&'a SimpleDep>) {
    match deps {
        Dep::Simple(s) => out.push(s),
        Dep::And(l) | Dep::Or(l) | Dep::Union(l) => {
            for d in l.iter().filter(|d| !d.is_empty()) {
                collect_simples(d, out);
            }
        }
    }
}

/// `deps_compare($a, $b)` — ordering used by `sort`.
pub fn deps_compare(a: &Dep, b: &Dep) -> Ordering {
    let mut as_: Vec<&SimpleDep> = Vec::new();
    let mut bs: Vec<&SimpleDep> = Vec::new();
    collect_simples(a, &mut as_);
    collect_simples(b, &mut bs);

    let mut ai = 0usize;
    let mut bi = 0usize;
    loop {
        let sa = as_.get(ai).copied();
        let sb = bs.get(bi).copied();
        ai += 1;
        bi += 1;
        let au = sa.map(|s| s.is_empty()).unwrap_or(true);
        let bu = sb.map(|s| s.is_empty()).unwrap_or(true);
        if au && bu {
            return Ordering::Equal;
        }
        if au {
            return Ordering::Less;
        }
        if bu {
            return Ordering::Greater;
        }
        let (sa, sb) = (sa.unwrap(), sb.unwrap());
        let pkg = sa
            .package
            .clone()
            .unwrap_or_default()
            .cmp(&sb.package.clone().unwrap_or_default());
        if pkg != Ordering::Equal {
            return pkg;
        }
        let rel = relation_rank(sa.relation).cmp(&relation_rank(sb.relation));
        if rel != Ordering::Equal {
            return rel;
        }
        // perl compares the stringified versions with `cmp`.
        let ver = sa
            .version
            .clone()
            .unwrap_or_default()
            .cmp(&sb.version.clone().unwrap_or_default());
        if ver != Ordering::Equal {
            return ver;
        }
    }
}

// ── parsing ────────────────────────────────────────────────────────────

/// `deps_concat(@dep_list)` — join defined items with `, `.
pub fn deps_concat(list: &[Option<String>]) -> String {
    list.iter()
        .filter_map(|s| s.as_deref())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Options for `deps_parse`, mirroring the perl keyword arguments.
#[derive(Debug, Clone)]
pub struct DepsOptions {
    pub use_arch: bool,
    pub reduce_arch: bool,
    pub host_arch: Option<String>,
    pub build_arch: Option<String>,
    pub use_profiles: bool,
    pub build_profiles: Option<Vec<String>>,
    pub reduce_profiles: bool,
    pub reduce_restrictions: bool,
    pub union: bool,
    /// `virtual` — only `=` relations allowed.
    pub virtual_: bool,
    /// `build_dep` — allows `:native` arch qualifier.
    pub build_dep: bool,
    /// `tests_dep` — allows `@`-containing package names; implies build_dep.
    pub tests_dep: bool,
}

impl Default for DepsOptions {
    fn default() -> Self {
        Self {
            use_arch: true,
            reduce_arch: false,
            host_arch: None,
            build_arch: None,
            use_profiles: true,
            build_profiles: None,
            reduce_profiles: false,
            reduce_restrictions: false,
            union: false,
            virtual_: false,
            build_dep: false,
            tests_dep: false,
        }
    }
}

/// `get_build_profiles()` — DEB_BUILD_PROFILES split on space, cached.
pub fn get_build_profiles() -> Vec<String> {
    static PROFILES: OnceLock<Vec<String>> = OnceLock::new();
    PROFILES
        .get_or_init(|| {
            std::env::var("DEB_BUILD_PROFILES")
                .map(|v| v.split(' ').map(|s| s.to_string()).collect())
                .unwrap_or_default()
        })
        .clone()
}

/// `parse_build_profiles($string)` — `<a b> <c>` → `[[a,b],[c]]`.
pub fn parse_build_profiles(string: &str) -> Vec<Vec<String>> {
    // $string =~ s/^\s*<\s*(.*)\s*>\s*$/$1/
    let inner = {
        let t = string.trim();
        let t = t.strip_prefix('<').unwrap_or(t);
        let t = t.strip_suffix('>').unwrap_or(t);
        t.trim().to_string()
    };
    // split /\s*>\s+<\s*/ — `>` whitespace+ `<`
    static SPLIT_RE: OnceLock<Regex> = OnceLock::new();
    let re = SPLIT_RE.get_or_init(|| Regex::new(r"\s*>\s+<\s*").unwrap());
    re.split(&inner)
        .map(|part| part.split(' ').map(|s| s.to_string()).collect())
        .collect()
}

/// `evaluate_restriction_formula(\@formula, \@profiles)` — DNF eval.
pub fn evaluate_restriction_formula(formula: &[Vec<String>], profiles: &[String]) -> bool {
    'outer: for restrlist in formula {
        for restriction in restrlist {
            let (negated, profile) = match restriction.strip_prefix('!') {
                Some(p) => (true, p),
                None => (false, restriction.as_str()),
            };
            let found = profiles.iter().any(|p| p == profile);
            if found == negated {
                continue 'outer;
            }
        }
        return true;
    }
    false
}

/// `debarch_is_illegal($arch)` (non-positive mode) — `!?[a-zA-Z0-9][a-zA-Z0-9-]*`.
fn debarch_is_illegal(arch_name: &str) -> bool {
    let body = arch_name.strip_prefix('!').unwrap_or(arch_name);
    let mut chars = body.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphanumeric() => {}
        _ => return true,
    }
    !chars.all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn simple_re(tests_dep: bool) -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    static RE_TESTS: OnceLock<Regex> = OnceLock::new();
    let cell = if tests_dep { &RE_TESTS } else { &RE };
    cell.get_or_init(|| {
        let pkg = if tests_dep {
            r"[\@a-zA-Z0-9][\@a-zA-Z0-9+.-]*"
        } else {
            r"[a-zA-Z0-9][a-zA-Z0-9+.-]*"
        };
        Regex::new(&format!(
            r"(?x)^\s*({pkg})(?::([a-zA-Z0-9][a-zA-Z0-9-]*))?(?:\s*\(\s*(<<|<=|=|>=|>>|[<>])\s*([^\)\s]+)\s*\))?(?:\s*\[\s*([^\]]+)\s*\])?((?:\s*<\s*[^>]+\s*>)*)\s*$"
        ))
        .unwrap()
    })
}

/// `Dpkg::Deps::Simple->new($dep, %opts)->parse_string($dep)`.
/// Returns Ok(None) when the dep does not parse, Ok(Some) on success,
/// Err(message) for fatal errors (propagated `error()`/die in perl).
fn parse_simple(dep: &str, opts: &DepsOptions) -> Result<Option<SimpleDep>, String> {
    let c = match simple_re(opts.tests_dep).captures(dep) {
        Some(c) => c,
        None => return Ok(None),
    };
    // $2 archqual — 'native' is build-dep only; perl returns early
    // leaving package undef (parse failure).
    if let Some(q) = c.get(2) {
        if q.as_str() == "native" && !opts.build_dep {
            return Ok(None);
        }
    }
    let mut s = SimpleDep::new();
    s.package = Some(c[1].to_string());
    s.archqual = c.get(2).map(|m| m.as_str().to_string());
    if let Some(r) = c.get(3) {
        s.relation = Rel::normalize(r.as_str());
    }
    if let Some(v) = c.get(4) {
        // Dpkg::Version->new is lenient at parse time; store raw.
        s.version = Some(v.as_str().to_string());
    }
    if let Some(a) = c.get(5) {
        // debarch_list_parse — split ' ', validate each entry.
        let list: Vec<String> = a.as_str().split(' ').map(|x| x.to_string()).collect();
        for ent in &list {
            if debarch_is_illegal(ent) {
                return Err(format!(
                    "'{}' is not a legal architecture in list '{}'",
                    ent,
                    a.as_str()
                ));
            }
        }
        s.arches = Some(list);
    }
    if let Some(r) = c.get(6) {
        if !r.as_str().is_empty() {
            s.restrictions = Some(parse_build_profiles(r.as_str()));
        }
    }
    Ok(Some(s))
}

/// `deps_parse($dep_line, %options)` — returns Ok(Some(dep)) on success,
/// Ok(None) when parsing failed after a warning (perl returns undef),
/// Err(message) for fatal `error()`/die conditions.
pub fn deps_parse(dep_line: &str, options: &DepsOptions) -> Result<Option<Dep>, String> {
    let mut opts = options.clone();
    if opts.reduce_restrictions {
        opts.reduce_arch = true;
        opts.reduce_profiles = true;
    }
    if opts.reduce_arch {
        if opts.host_arch.is_none() {
            opts.host_arch = Some(arch::get_host_arch());
        }
        if opts.build_arch.is_none() {
            opts.build_arch = Some(arch::get_build_arch());
        }
    }
    if opts.reduce_profiles && opts.build_profiles.is_none() {
        opts.build_profiles = Some(get_build_profiles());
    }
    if opts.tests_dep {
        opts.build_dep = true;
    }

    // Merge in a single line: \s*[\r\n]\s* → ' ', trim.
    static NL_RE: OnceLock<Regex> = OnceLock::new();
    let nl = NL_RE.get_or_init(|| Regex::new(r"\s*[\r\n]\s*").unwrap());
    let line = nl.replace_all(dep_line, " ");
    let line = line.trim().to_string();

    // split /\s*,\s*/m — perl split drops trailing empty fields.
    static COMMA_RE: OnceLock<Regex> = OnceLock::new();
    let comma = COMMA_RE.get_or_init(|| Regex::new(r"\s*,\s*").unwrap());
    let mut parts: Vec<&str> = comma.split(&line).collect();
    while parts.last() == Some(&"") {
        parts.pop();
    }

    let mut dep_list: Vec<Dep> = Vec::new();
    for dep_and in parts {
        // split /\s*\|\s*/m — same trailing-empty rule.
        static PIPE_RE: OnceLock<Regex> = OnceLock::new();
        let pipe = PIPE_RE.get_or_init(|| Regex::new(r"\s*\|\s*").unwrap());
        let mut or_parts: Vec<&str> = pipe.split(dep_and).collect();
        while or_parts.last() == Some(&"") {
            or_parts.pop();
        }
        let mut or_list: Vec<Dep> = Vec::new();
        for dep_or in or_parts {
            let mut simple = match parse_simple(dep_or, &opts)? {
                Some(s) => s,
                None => {
                    warning(&format!("can't parse dependency {}", dep_or));
                    return Ok(None);
                }
            };
            if opts.virtual_ && simple.relation.is_some() && simple.relation != Some(Rel::Eq) {
                warning(&format!(
                    "virtual dependency contains invalid relation: {}",
                    simple.output()
                ));
                return Ok(None);
            }
            if !opts.use_arch {
                simple.arches = None;
            }
            if opts.reduce_arch {
                let host = opts.host_arch.clone().unwrap_or_default();
                simple.reduce_arch(&host);
                if simple.package.is_none() {
                    continue;
                }
            }
            if !opts.use_profiles {
                simple.restrictions = None;
            }
            if opts.reduce_profiles {
                let profs = opts.build_profiles.clone().unwrap_or_default();
                simple.reduce_profiles(&profs);
                if simple.package.is_none() {
                    continue;
                }
            }
            or_list.push(Dep::Simple(simple));
        }
        if or_list.is_empty() {
            continue;
        }
        if or_list.len() == 1 {
            dep_list.push(or_list.remove(0));
        } else {
            dep_list.push(Dep::Or(or_list));
        }
    }

    let mut dep_and = if opts.union {
        Dep::Union(Vec::new())
    } else {
        Dep::And(Vec::new())
    };
    for dep in dep_list {
        if opts.union && !matches!(dep, Dep::Simple(_)) {
            warning("an union dependency can only contain simple dependencies");
            return Ok(None);
        }
        dep_and.add(dep);
    }
    Ok(Some(dep_and))
}

/// `get_min_version_from_deps($dep, $pkg)` — strongest `>=`/`>` version
/// among Simple deps on `$pkg` (perl Deps.pm helper used by shlibdeps).
pub fn min_version_for_pkg(dep: &Dep, pkg: &str) -> Option<String> {
    fn walk(d: &Dep, pkg: &str, best: &mut Option<String>) {
        match d {
            Dep::Simple(s) => {
                if s.package.as_deref() == Some(pkg) {
                    if let (Some(rel), Some(ver)) = (s.relation, s.version.as_deref()) {
                        if matches!(rel, Rel::Ge | Rel::Gt) {
                            let better = match best.as_deref() {
                                None => true,
                                Some(b) => Rel::Gt.satisfied_by(ver, b),
                            };
                            if better {
                                *best = Some(ver.to_string());
                            }
                        }
                    }
                }
            }
            Dep::And(l) | Dep::Or(l) | Dep::Union(l) => {
                for sub in l {
                    walk(sub, pkg, best);
                }
            }
        }
    }
    let mut best = None;
    walk(dep, pkg, &mut best);
    best
}

/// `version_compare_relation($minver, REL_GT, $res)` shorthand.
pub fn version_gt(a: &str, b: &str) -> bool {
    Rel::Gt.satisfied_by(a, b)
}

/// `field_capitalize($field)` — lc + ucfirst per `-`-separated word
/// (known-field table only affects fields not in the dep-field set).
pub fn field_capitalize(field: &str) -> String {
    field
        .to_lowercase()
        .split('-')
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
