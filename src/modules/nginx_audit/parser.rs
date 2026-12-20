//! Minimal nginx configuration parser for the `nginx_audit` module.
//!
//! Produces a directive tree with `include` expanded in place: an `include`
//! directive keeps its own position and carries the parsed contents of the
//! files it matched in [`Directive::included`], so the audit can both treat
//! includes as transparent ([`flatten`]) and tell which include brought a
//! directive into a block.
//!
//! The tokenizer follows nginx's `ngx_conf_read_token` closely enough for
//! real configs: `#` starts a comment only at the start of a token, single
//! and double quoted strings take `\"`, `\'`, `\\`, `\n`, `\r`, `\t`
//! escapes, a backslash outside quotes protects the next character, a bare
//! word ends only at whitespace, `;` or `{`, and `${var}` inside a word does
//! not open a block. Nothing here ever fails
//! the whole parse: unreadable files, include cycles and syntax errors are
//! recorded as warnings and the rest of the config is still returned.

use std::path::{Path, PathBuf};

/// Includes nested deeper than this are not followed (nginx has no limit,
/// but a deeper chain is a cycle we failed to spot or a broken config).
const MAX_INCLUDE_DEPTH: usize = 16;
/// Files larger than this are not parsed (the Aegis blocklist map is the
/// biggest file expected, ~40 bytes per blocked IP).
const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Upper bound on files parsed per run, against pathological globs.
const MAX_FILES: usize = 2000;

/// One nginx directive: `name arg...;` or `name arg... { children }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directive {
    pub name: String,
    pub args: Vec<String>,
    /// Body of a block directive (`server { ... }`), `None` for a simple one.
    pub children: Option<Vec<Directive>>,
    /// For `include`: the directives of every matched file, in nginx's
    /// order (lexically sorted glob matches). Empty for anything else.
    pub included: Vec<Directive>,
    pub source_file: PathBuf,
    /// 1-based line of the directive name.
    pub line: usize,
    /// 1-based line of the terminating `;` or closing `}` (equal to `line`
    /// for a one-line directive). Lets a caller insert text after it.
    pub end_line: usize,
}

impl Directive {
    /// True for a directive named `name` (nginx names are case-sensitive).
    pub fn is(&self, name: &str) -> bool {
        self.name == name
    }
}

/// A parsed configuration tree plus what the parse touched.
#[derive(Debug, Clone, Default)]
pub struct ParsedConfig {
    /// Top-level (main context) directives of the root file.
    pub root: Vec<Directive>,
    /// nginx prefix used for relative include paths (the root file's dir).
    pub prefix: PathBuf,
    /// Every file that was read, in parse order (for change detection).
    pub files: Vec<PathBuf>,
    /// Directories whose listing a glob include depended on (a new file in
    /// `sites-enabled/` changes the directory mtime, not any parsed file).
    pub glob_dirs: Vec<PathBuf>,
    /// Non-fatal problems (unreadable file, cycle, syntax error).
    pub warnings: Vec<String>,
}

/// Directives of `dirs` with every `include` replaced by its contents,
/// recursively. Block bodies are not entered.
pub fn flatten(dirs: &[Directive]) -> Vec<&Directive> {
    let mut out = Vec::new();
    flatten_into(dirs, &mut out);
    out
}

fn flatten_into<'a>(dirs: &'a [Directive], out: &mut Vec<&'a Directive>) {
    for d in dirs {
        if d.is("include") {
            flatten_into(&d.included, out);
        } else {
            out.push(d);
        }
    }
}

/// Parse `root` (normally `/etc/nginx/nginx.conf`) and every file it
/// includes. Relative include paths resolve against the root file's
/// directory, like nginx's conf prefix.
pub fn parse_config(root: &Path) -> ParsedConfig {
    let prefix = root
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/"));
    let mut p = Parser {
        prefix: prefix.clone(),
        files: Vec::new(),
        glob_dirs: Vec::new(),
        warnings: Vec::new(),
        stack: Vec::new(),
    };
    let root_dirs = p.parse_file(root, 0).unwrap_or_default();
    ParsedConfig {
        root: root_dirs,
        prefix,
        files: p.files,
        glob_dirs: p.glob_dirs,
        warnings: p.warnings,
    }
}

/// Parse a config text in isolation (includes are kept unexpanded).
#[cfg(test)]
pub fn parse_str(text: &str, file: &Path) -> (Vec<Directive>, Vec<String>) {
    let mut warnings = Vec::new();
    let tokens = tokenize(text, file, &mut warnings);
    let mut pos = 0;
    let dirs = build(&tokens, &mut pos, file, false, &mut warnings);
    (dirs, warnings)
}

struct Parser {
    prefix: PathBuf,
    files: Vec<PathBuf>,
    glob_dirs: Vec<PathBuf>,
    warnings: Vec<String>,
    /// Canonical paths of the files currently being parsed (cycle check).
    stack: Vec<PathBuf>,
}

impl Parser {
    /// Read, tokenize and build one file, then expand its includes.
    fn parse_file(&mut self, path: &Path, depth: usize) -> Option<Vec<Directive>> {
        if self.files.len() >= MAX_FILES {
            self.warn(format!(
                "{}: not parsed, more than {MAX_FILES} files",
                path.display()
            ));
            return None;
        }
        // Canonical path follows sites-enabled symlinks, so a cycle through
        // a symlink is still caught.
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if self.stack.contains(&canonical) {
            self.warn(format!(
                "{}: include cycle, not followed again",
                path.display()
            ));
            return None;
        }
        match std::fs::metadata(path) {
            Ok(m) if !m.is_file() => {
                self.warn(format!("{}: not a regular file", path.display()));
                return None;
            }
            Ok(m) if m.len() > MAX_FILE_BYTES => {
                self.warn(format!(
                    "{}: larger than {} MiB, not parsed",
                    path.display(),
                    MAX_FILE_BYTES >> 20
                ));
                return None;
            }
            Ok(_) => {}
            Err(e) => {
                self.warn(format!("{}: cannot read ({e})", path.display()));
                return None;
            }
        }
        let text = match std::fs::read(path) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(e) => {
                self.warn(format!("{}: cannot read ({e})", path.display()));
                return None;
            }
        };
        self.files.push(path.to_path_buf());

        let tokens = tokenize(&text, path, &mut self.warnings);
        let mut pos = 0;
        let mut dirs = build(&tokens, &mut pos, path, false, &mut self.warnings);

        self.stack.push(canonical);
        self.expand_includes(&mut dirs, depth);
        self.stack.pop();
        Some(dirs)
    }

    /// Expand every `include` in `dirs` and in nested block bodies.
    fn expand_includes(&mut self, dirs: &mut [Directive], depth: usize) {
        for d in dirs.iter_mut() {
            if d.is("include") && d.children.is_none() {
                let Some(pattern) = d.args.first().cloned() else {
                    continue;
                };
                if depth + 1 > MAX_INCLUDE_DEPTH {
                    self.warn(format!(
                        "{}:{}: include nested deeper than {MAX_INCLUDE_DEPTH}, not followed",
                        d.source_file.display(),
                        d.line
                    ));
                    continue;
                }
                let mut included = Vec::new();
                for file in self.resolve_include(&pattern, d) {
                    if let Some(sub) = self.parse_file(&file, depth + 1) {
                        included.extend(sub);
                    }
                }
                d.included = included;
            } else if let Some(children) = d.children.as_mut() {
                self.expand_includes(children, depth);
            }
        }
    }

    /// Files matched by an include pattern, lexically sorted like glob(3).
    fn resolve_include(&mut self, pattern: &str, at: &Directive) -> Vec<PathBuf> {
        let path = if Path::new(pattern).is_absolute() {
            PathBuf::from(pattern)
        } else {
            self.prefix.join(pattern)
        };
        if !has_glob_meta(pattern) {
            return vec![path];
        }
        let mut out = Vec::new();
        expand_glob(&path, &mut out, &mut self.glob_dirs);
        out.retain(|p| {
            // glob(3) also returns directories; nginx would then fail to
            // open them. Skip quietly (sites-enabled/ rarely has subdirs).
            !p.is_dir()
        });
        out.sort();
        if out.is_empty() {
            tracing::debug!(
                file = %at.source_file.display(),
                line = at.line,
                pattern,
                "nginx include glob matched nothing"
            );
        }
        out
    }

    fn warn(&mut self, msg: String) {
        tracing::debug!(warning = %msg, "nginx config parse warning");
        self.warnings.push(msg);
    }
}

fn has_glob_meta(s: &str) -> bool {
    s.contains(['*', '?', '['])
}

/// Expand a glob path component by component (std only). Components
/// without wildcards are joined as-is; wildcard components list the
/// directory. Like glob(3) without GLOB_PERIOD, a wildcard does not match a
/// leading `.`.
fn expand_glob(pattern: &Path, out: &mut Vec<PathBuf>, glob_dirs: &mut Vec<PathBuf>) {
    let mut bases = vec![PathBuf::new()];
    let components: Vec<_> = pattern.components().collect();
    for (i, comp) in components.iter().enumerate() {
        let part = comp.as_os_str().to_string_lossy();
        let last = i + 1 == components.len();
        let mut next = Vec::new();
        for base in &bases {
            if !has_glob_meta(&part) {
                let p = base.join(comp.as_os_str());
                if last || p.is_dir() {
                    next.push(p);
                }
                continue;
            }
            let dir = if base.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                base.clone()
            };
            if !glob_dirs.contains(&dir) {
                glob_dirs.push(dir.clone());
            }
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') && !part.starts_with('.') {
                    continue;
                }
                if glob_match(&part, &name) {
                    let p = base.join(&name);
                    if last || p.is_dir() {
                        next.push(p);
                    }
                }
            }
        }
        bases = next;
        if bases.is_empty() {
            return;
        }
    }
    // symlink_metadata keeps dangling symlinks, so parse_file reports them.
    out.extend(bases.into_iter().filter(|p| p.symlink_metadata().is_ok()));
}

/// Shell-style match of one path component: `*`, `?`, `[abc]`, `[a-z]`,
/// `[!x]` / `[^x]`, and `\` escaping the next character.
pub fn glob_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    glob_match_at(&p, &n)
}

fn glob_match_at(p: &[char], n: &[char]) -> bool {
    // Iterative matcher with single-star backtracking.
    let (mut pi, mut ni) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ni < n.len() {
        if pi < p.len() {
            match p[pi] {
                '*' => {
                    star = Some((pi, ni));
                    pi += 1;
                    continue;
                }
                '?' => {
                    pi += 1;
                    ni += 1;
                    continue;
                }
                '[' => {
                    if let Some((matched, len)) = match_class(&p[pi..], n[ni]) {
                        if matched {
                            pi += len;
                            ni += 1;
                            continue;
                        }
                    } else if n[ni] == '[' {
                        // Unterminated class: a literal '['.
                        pi += 1;
                        ni += 1;
                        continue;
                    }
                }
                '\\' if pi + 1 < p.len() => {
                    if p[pi + 1] == n[ni] {
                        pi += 2;
                        ni += 1;
                        continue;
                    }
                }
                c => {
                    if c == n[ni] {
                        pi += 1;
                        ni += 1;
                        continue;
                    }
                }
            }
        }
        match star {
            Some((sp, sn)) => {
                pi = sp + 1;
                ni = sn + 1;
                star = Some((sp, sn + 1));
            }
            None => return false,
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

/// Match `c` against a `[...]` class at the start of `p`. Returns
/// `(matched, class_length)`, or `None` when the class is unterminated.
fn match_class(p: &[char], c: char) -> Option<(bool, usize)> {
    let mut i = 1;
    let negate = matches!(p.get(i), Some('!') | Some('^'));
    if negate {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    while i < p.len() {
        if p[i] == ']' && !first {
            return Some((matched != negate, i + 1));
        }
        first = false;
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            if p[i] <= c && c <= p[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if p[i] == c {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Tokenizer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Word(String),
    Semi,
    Open,
    Close,
}

/// Split config text into tokens with their 1-based line numbers.
fn tokenize(text: &str, file: &Path, warnings: &mut Vec<String>) -> Vec<(Tok, usize)> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    let mut line = 1;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\n' => {
                line += 1;
                i += 1;
            }
            c if c.is_whitespace() => i += 1,
            '#' => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            ';' => {
                out.push((Tok::Semi, line));
                i += 1;
            }
            '{' => {
                out.push((Tok::Open, line));
                i += 1;
            }
            '}' => {
                out.push((Tok::Close, line));
                i += 1;
            }
            '"' | '\'' => {
                let start_line = line;
                let quote = c;
                let mut s = String::new();
                i += 1;
                let mut closed = false;
                while i < chars.len() {
                    let ch = chars[i];
                    if ch == '\\' && i + 1 < chars.len() {
                        let next = chars[i + 1];
                        match next {
                            '"' | '\'' | '\\' => s.push(next),
                            'n' => s.push('\n'),
                            'r' => s.push('\r'),
                            't' => s.push('\t'),
                            _ => {
                                s.push('\\');
                                s.push(next);
                            }
                        }
                        if next == '\n' {
                            line += 1;
                        }
                        i += 2;
                        continue;
                    }
                    if ch == '\n' {
                        line += 1;
                    }
                    i += 1;
                    if ch == quote {
                        closed = true;
                        break;
                    }
                    s.push(ch);
                }
                if !closed {
                    warnings.push(format!(
                        "{}:{}: unterminated quoted string",
                        file.display(),
                        start_line
                    ));
                }
                out.push((Tok::Word(s), start_line));
            }
            _ => {
                let start_line = line;
                let mut s = String::new();
                while i < chars.len() {
                    let ch = chars[i];
                    if ch == '\\' && i + 1 < chars.len() {
                        // Outside quotes a backslash protects the next char;
                        // nginx keeps it for anything but a quote/backslash
                        // (regexes like `\.php$` must survive).
                        let next = chars[i + 1];
                        if matches!(next, '"' | '\'' | '\\') {
                            s.push(next);
                        } else {
                            s.push('\\');
                            s.push(next);
                        }
                        if next == '\n' {
                            line += 1;
                        }
                        i += 2;
                        continue;
                    }
                    // Like nginx, only whitespace, `;` and `{` end a bare
                    // word; a `}` inside one is literal (`${1}`, `a}`).
                    if ch.is_whitespace() || ch == ';' {
                        break;
                    }
                    if ch == '{' {
                        // `${var}` is a variable, not a block.
                        if s.ends_with('$') {
                            s.push(ch);
                            i += 1;
                            continue;
                        }
                        break;
                    }
                    s.push(ch);
                    i += 1;
                }
                out.push((Tok::Word(s), start_line));
            }
        }
    }
    out
}

/// Build directives from tokens starting at `*pos`. With `in_block`, stops
/// after the matching `}`.
fn build(
    tokens: &[(Tok, usize)],
    pos: &mut usize,
    file: &Path,
    in_block: bool,
    warnings: &mut Vec<String>,
) -> Vec<Directive> {
    let mut out = Vec::new();
    let mut words: Vec<(String, usize)> = Vec::new();
    while *pos < tokens.len() {
        let (tok, line) = &tokens[*pos];
        *pos += 1;
        match tok {
            Tok::Word(w) => words.push((w.clone(), *line)),
            Tok::Semi => {
                if let Some(d) = make_directive(&mut words, None, file, *line) {
                    out.push(d);
                } else {
                    warnings.push(format!("{}:{}: unexpected \";\"", file.display(), line));
                }
            }
            Tok::Open => {
                let children = build(tokens, pos, file, true, warnings);
                // Line of the matching `}` (or of the last token at EOF).
                let end = tokens
                    .get((*pos).saturating_sub(1))
                    .map(|(_, l)| *l)
                    .unwrap_or(*line);
                if let Some(d) = make_directive(&mut words, Some(children), file, end) {
                    out.push(d);
                } else {
                    warnings.push(format!("{}:{}: unexpected \"{{\"", file.display(), line));
                }
            }
            Tok::Close => {
                if !words.is_empty() {
                    warnings.push(format!(
                        "{}:{}: directive \"{}\" is not terminated by \";\"",
                        file.display(),
                        line,
                        words[0].0
                    ));
                    words.clear();
                }
                if in_block {
                    return out;
                }
                warnings.push(format!("{}:{}: unexpected \"}}\"", file.display(), line));
            }
        }
    }
    if !words.is_empty() {
        warnings.push(format!(
            "{}:{}: unexpected end of file, expecting \";\" or \"}}\"",
            file.display(),
            words[0].1
        ));
    } else if in_block {
        warnings.push(format!(
            "{}: unexpected end of file, expecting \"}}\"",
            file.display()
        ));
    }
    out
}

fn make_directive(
    words: &mut Vec<(String, usize)>,
    children: Option<Vec<Directive>>,
    file: &Path,
    end_line: usize,
) -> Option<Directive> {
    if words.is_empty() {
        return None;
    }
    let mut it = std::mem::take(words).into_iter();
    let (name, line) = it.next()?;
    Some(Directive {
        name,
        args: it.map(|(w, _)| w).collect(),
        children,
        included: Vec::new(),
        source_file: file.to_path_buf(),
        line,
        end_line,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn p(text: &str) -> (Vec<Directive>, Vec<String>) {
        parse_str(text, Path::new("/t/nginx.conf"))
    }

    #[test]
    fn end_line_marks_terminator() {
        let (d, w) = p("a 1;\nif ($x) { return 403; }\nserver {\n  b\n    2;\n}\n");
        assert!(w.is_empty(), "{w:?}");
        assert_eq!((d[0].line, d[0].end_line), (1, 1));
        assert_eq!((d[1].line, d[1].end_line), (2, 2));
        assert_eq!((d[2].line, d[2].end_line), (3, 6));
        let b = &d[2].children.as_ref().unwrap()[0];
        assert_eq!((b.line, b.end_line), (4, 5));
    }

    #[test]
    fn simple_and_block_directives() {
        let (d, w) = p("user www-data;\nevents {\n  worker_connections 768;\n}\n");
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].name, "user");
        assert_eq!(d[0].args, vec!["www-data"]);
        assert_eq!(d[0].line, 1);
        assert!(d[0].children.is_none());
        let ev = d[1].children.as_ref().unwrap();
        assert_eq!(ev[0].name, "worker_connections");
        assert_eq!(ev[0].line, 3);
    }

    #[test]
    fn quotes_containing_semicolon_and_braces() {
        let text = r#"log_format x '$remote_addr; {not a block}' "a \"q\" b";
add_header X-Test "v; w" always;
location ~ "^/a{2}$" { return 404; }
"#;
        let (d, w) = p(text);
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(d.len(), 3);
        assert_eq!(
            d[0].args,
            vec!["x", "$remote_addr; {not a block}", "a \"q\" b"]
        );
        assert_eq!(d[1].args, vec!["X-Test", "v; w", "always"]);
        assert_eq!(d[2].args, vec!["~", "^/a{2}$"]);
        assert_eq!(d[2].children.as_ref().unwrap()[0].name, "return");
    }

    #[test]
    fn comments_and_hash_inside_words() {
        let text = "# full line { ; }\nlisten 80; # trailing { comment\nset $a foo#bar;\n";
        let (d, w) = p(text);
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].args, vec!["80"]);
        assert_eq!(d[1].args, vec!["$a", "foo#bar"]);
        assert_eq!(d[1].line, 3);
    }

    #[test]
    fn nested_locations_and_if() {
        let text = "server {\n server_name a.example;\n location / {\n  location /x/ { proxy_pass http://127.0.0.1:1; }\n }\n if ($aegis_blocked) { return 444; }\n}\n";
        let (d, w) = p(text);
        assert!(w.is_empty(), "{w:?}");
        let srv = d[0].children.as_ref().unwrap();
        let loc = srv[1].children.as_ref().unwrap();
        assert_eq!(loc[0].args, vec!["/x/"]);
        assert_eq!(loc[0].children.as_ref().unwrap()[0].name, "proxy_pass");
        assert_eq!(srv[2].name, "if");
        assert_eq!(srv[2].args, vec!["($aegis_blocked)"]);
    }

    #[test]
    fn variable_braces_and_escaped_regex() {
        let (d, w) = p("rewrite ^/(.*)\\.php$ /${1}x last;\n");
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(d[0].args, vec!["^/(.*)\\.php$", "/${1}x", "last"]);
    }

    #[test]
    fn syntax_errors_are_warnings() {
        let (d, w) = p("a 1;\n}\nb 2;\nserver { c 3;\n");
        assert_eq!(
            d.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(),
            ["a", "b", "server"]
        );
        assert!(w.iter().any(|x| x.contains("unexpected \"}\"")), "{w:?}");
        assert!(w.iter().any(|x| x.contains("end of file")), "{w:?}");
    }

    #[test]
    fn glob_matching() {
        assert!(glob_match("*.conf", "a.conf"));
        assert!(!glob_match("*.conf", "a.conf.bak"));
        assert!(glob_match("*", "tina.example"));
        assert!(glob_match("site-?.conf", "site-1.conf"));
        assert!(glob_match("[a-c]*", "beta"));
        assert!(!glob_match("[!a-c]*", "beta"));
        assert!(glob_match("a*b*c", "aXXbYYc"));
        assert!(!glob_match("a*b*c", "aXXbYY"));
    }

    #[test]
    fn includes_globs_sorted_symlinks_and_cycles() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("sites-available")).unwrap();
        fs::create_dir_all(root.join("sites-enabled")).unwrap();
        fs::create_dir_all(root.join("conf.d")).unwrap();
        fs::write(
            root.join("nginx.conf"),
            "http {\n include conf.d/*.conf;\n include sites-enabled/*;\n}\n",
        )
        .unwrap();
        fs::write(root.join("conf.d/b.conf"), "b_directive on;\n").unwrap();
        fs::write(root.join("conf.d/a.conf"), "a_directive on;\n").unwrap();
        fs::write(root.join("conf.d/ignored.txt"), "nope on;\n").unwrap();
        fs::write(root.join("conf.d/.hidden.conf"), "hidden on;\n").unwrap();
        fs::write(
            root.join("sites-available/z.example"),
            "server { server_name z.example; }\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            root.join("sites-available/z.example"),
            root.join("sites-enabled/z.example"),
        )
        .unwrap();
        // Cycle: loop.conf includes itself through a relative path.
        fs::write(
            root.join("sites-enabled/loop"),
            "include sites-enabled/loop;\n",
        )
        .unwrap();
        // Dangling symlink: warning, not failure.
        std::os::unix::fs::symlink(
            root.join("sites-available/missing"),
            root.join("sites-enabled/zz-dangling"),
        )
        .unwrap();

        let cfg = parse_config(&root.join("nginx.conf"));
        let http = &cfg.root[0];
        let body = http.children.as_ref().unwrap();
        let flat: Vec<&str> = flatten(body).iter().map(|d| d.name.as_str()).collect();
        assert_eq!(flat, ["a_directive", "b_directive", "server"]);
        let srv = flatten(body)[2];
        assert_eq!(srv.source_file, root.join("sites-enabled/z.example"));
        assert!(cfg.warnings.iter().any(|w| w.contains("include cycle")));
        assert!(cfg.warnings.iter().any(|w| w.contains("zz-dangling")));
        assert!(cfg.glob_dirs.contains(&root.join("conf.d")));
        assert!(cfg.files.contains(&root.join("sites-enabled/z.example")));
    }

    #[test]
    fn include_depth_is_capped() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for i in 0..20 {
            fs::write(
                root.join(format!("f{i}.conf")),
                format!("include f{}.conf;\nlevel{i} x;\n", i + 1),
            )
            .unwrap();
        }
        fs::write(root.join("f20.conf"), "deepest x;\n").unwrap();
        let cfg = parse_config(&root.join("f0.conf"));
        let names: Vec<String> = flatten(&cfg.root).iter().map(|d| d.name.clone()).collect();
        assert!(names.contains(&"level0".to_string()));
        assert!(!names.contains(&"deepest".to_string()));
        assert!(cfg.warnings.iter().any(|w| w.contains("nested deeper")));
    }

    #[test]
    fn unreadable_root_is_a_warning() {
        let cfg = parse_config(Path::new("/nonexistent/aegis-test/nginx.conf"));
        assert!(cfg.root.is_empty());
        assert_eq!(cfg.warnings.len(), 1);
    }
}
