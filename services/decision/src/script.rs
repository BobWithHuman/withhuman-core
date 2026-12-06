//! A shell command read by its structure: its words, the operators between its simple commands,
//! its groups and subshells, its here-documents. What [`only_scratch_work`] needs to tell whether a
//! multi-line check script (`set -u`, `T=$(mktemp -d)`, `cd "$T" || exit 1`, a `run() { … }`
//! helper) writes only in temporary directories (#221).

use std::collections::HashMap;

/// The longest command read: past it, nothing is taken for scratch work.
const MAX_LEN: usize = 64 * 1024;
/// How deep subshells and groups may nest.
const MAX_DEPTH: usize = 16;

/// The word put where a here-document stands (no shell word can hold a NUL).
const HERE_DOC: &str = "\u{0}<<";

/// An operator between simple commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    And,
    Or,
    Semi,
    Newline,
    Pipe,
    Background,
    OpenParen,
    CloseParen,
    OpenBrace,
    CloseBrace,
}

/// A word (quotes taken off, `$( … )` kept whole) or an operator.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    Op(Op),
}

/// The tokens of `command`, here-document bodies and comments left out; none when it is too long,
/// a quote or a substitution is left open, or it holds a `case` (whose `pattern)` reads as a close).
fn lex(command: &str) -> Option<Vec<Token>> {
    lex_with_docs(command).map(|(tokens, _)| tokens)
}

/// [`lex`], and the bodies of its here-documents in the order their [`HERE_DOC`] words stand.
fn lex_with_docs(command: &str) -> Option<(Vec<Token>, Vec<String>)> {
    if command.len() > MAX_LEN {
        return None;
    }
    let chars: Vec<char> = command.chars().collect();
    let mut tokens = Vec::new();
    let mut word = String::new();
    // Whether the word started, even empty (`''`).
    let mut started = false;
    let mut pending_docs: Vec<(String, bool)> = Vec::new();
    let mut docs: Vec<String> = Vec::new();
    let mut at = 0;
    let flush = |tokens: &mut Vec<Token>, word: &mut String, started: &mut bool| {
        if *started {
            let text = std::mem::take(word);
            tokens.push(match text.as_str() {
                "{" => Token::Op(Op::OpenBrace),
                "}" => Token::Op(Op::CloseBrace),
                _ => Token::Word(text),
            });
            *started = false;
        }
    };
    while at < chars.len() {
        let c = chars[at];
        match c {
            '\\' if chars.get(at + 1) == Some(&'\n') => at += 2,
            '\\' => {
                if let Some(&next) = chars.get(at + 1) {
                    word.push(next);
                }
                started = true;
                at += 2;
            }
            '\'' => {
                let close = (at + 1..chars.len()).find(|&i| chars[i] == '\'')?;
                word.extend(&chars[at + 1..close]);
                started = true;
                at = close + 1;
            }
            '"' => {
                let mut i = at + 1;
                loop {
                    match chars.get(i)? {
                        '"' => break,
                        '\\' => {
                            if let Some(&next) = chars.get(i + 1) {
                                word.push(next);
                            }
                            i += 2;
                        }
                        '$' if chars.get(i + 1) == Some(&'(') => {
                            let end = substitution_end(&chars, i + 1)?;
                            word.extend(&chars[i..=end]);
                            i = end + 1;
                        }
                        &other => {
                            word.push(other);
                            i += 1;
                        }
                    }
                }
                started = true;
                at = i + 1;
            }
            '`' => {
                let close = (at + 1..chars.len()).find(|&i| chars[i] == '`')?;
                word.extend(&chars[at..=close]);
                started = true;
                at = close + 1;
            }
            '$' if chars.get(at + 1) == Some(&'(') => {
                let end = substitution_end(&chars, at + 1)?;
                word.extend(&chars[at..=end]);
                started = true;
                at = end + 1;
            }
            '#' if !started => {
                while at < chars.len() && chars[at] != '\n' {
                    at += 1;
                }
            }
            '\n' => {
                flush(&mut tokens, &mut word, &mut started);
                tokens.push(Token::Op(Op::Newline));
                at += 1;
                // The bodies of here-documents opened on this line.
                for (delimiter, strip) in pending_docs.drain(..) {
                    let mut body = String::new();
                    loop {
                        if at >= chars.len() {
                            break;
                        }
                        let end = (at..chars.len())
                            .find(|&i| chars[i] == '\n')
                            .unwrap_or(chars.len());
                        let line: String = chars[at..end].iter().collect();
                        at = (end + 1).min(chars.len());
                        let line = if strip {
                            line.trim_start_matches('\t')
                        } else {
                            &line
                        };
                        if line == delimiter {
                            break;
                        }
                        body.push_str(line);
                        body.push('\n');
                    }
                    docs.push(body);
                }
            }
            c if c.is_whitespace() => {
                flush(&mut tokens, &mut word, &mut started);
                at += 1;
            }
            ';' => {
                if chars.get(at + 1) == Some(&';') {
                    return None;
                }
                flush(&mut tokens, &mut word, &mut started);
                tokens.push(Token::Op(Op::Semi));
                at += 1;
            }
            '&' => {
                if chars.get(at + 1) == Some(&'&') {
                    flush(&mut tokens, &mut word, &mut started);
                    tokens.push(Token::Op(Op::And));
                    at += 2;
                } else if chars.get(at + 1) == Some(&'>') || word.ends_with('>') {
                    // `&>file`, `2>&1`: part of a redirect.
                    word.push('&');
                    started = true;
                    at += 1;
                } else {
                    flush(&mut tokens, &mut word, &mut started);
                    tokens.push(Token::Op(Op::Background));
                    at += 1;
                }
            }
            '|' => {
                flush(&mut tokens, &mut word, &mut started);
                if chars.get(at + 1) == Some(&'|') {
                    tokens.push(Token::Op(Op::Or));
                    at += 2;
                } else {
                    tokens.push(Token::Op(Op::Pipe));
                    at += if chars.get(at + 1) == Some(&'&') {
                        2
                    } else {
                        1
                    };
                }
            }
            '(' => {
                flush(&mut tokens, &mut word, &mut started);
                tokens.push(Token::Op(Op::OpenParen));
                at += 1;
            }
            ')' => {
                flush(&mut tokens, &mut word, &mut started);
                tokens.push(Token::Op(Op::CloseParen));
                at += 1;
            }
            '<' if chars.get(at + 1) == Some(&'<') && chars.get(at + 2) != Some(&'<') => {
                // A here-document: `<<EOF`, `<<-EOF`, `<<'EOF'`.
                flush(&mut tokens, &mut word, &mut started);
                let mut i = at + 2;
                let strip = chars.get(i) == Some(&'-');
                if strip {
                    i += 1;
                }
                while chars.get(i).is_some_and(|c| *c == ' ' || *c == '\t') {
                    i += 1;
                }
                let mut delimiter = String::new();
                while let Some(&d) = chars.get(i) {
                    if d.is_whitespace() || matches!(d, ';' | '&' | '|' | '(' | ')' | '<' | '>') {
                        break;
                    }
                    if d != '\'' && d != '"' && d != '\\' {
                        delimiter.push(d);
                    }
                    i += 1;
                }
                if delimiter.is_empty() {
                    return None;
                }
                pending_docs.push((delimiter, strip));
                // Where it stands: the command reads its standard input from text it carries.
                tokens.push(Token::Word(HERE_DOC.to_owned()));
                at = i;
            }
            '>' | '<'
                if started
                    && !word.chars().all(|c| c.is_ascii_digit())
                    && !word.ends_with(['>', '<', '&']) =>
            {
                // `cmd>file`: the redirect is a word of its own.
                flush(&mut tokens, &mut word, &mut started);
                word.push(c);
                started = true;
                at += 1;
            }
            _ => {
                word.push(c);
                started = true;
                at += 1;
            }
        }
    }
    flush(&mut tokens, &mut word, &mut started);
    if !pending_docs.is_empty() {
        // A here-document never closed runs to the end: still read.
    }
    if tokens
        .iter()
        .any(|token| matches!(token, Token::Word(word) if word == "case"))
    {
        return None;
    }
    Some((tokens, docs))
}

/// The index of the `)` closing the substitution whose `(` is at `open`.
fn substitution_end(chars: &[char], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut i = open;
    while i < chars.len() {
        let c = chars[i];
        match quote {
            Some(q) if c == q => quote = None,
            Some('"') if c == '\\' => i += 1,
            Some(_) => {}
            None => match c {
                '\'' | '"' => quote = Some(c),
                '\\' => i += 1,
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            },
        }
        i += 1;
    }
    None
}

/// Where a path a command names lands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// Under a temporary directory.
    Temp,
    /// Under the working directory.
    Workspace,
    /// `/dev/null` and the like.
    Device,
    /// Relative: wherever the shell is.
    Relative,
    /// Anywhere else, or not known.
    Other,
}

/// What a shell variable holds, as far as the command shows.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    /// A fresh `mktemp`, or a literal path under a temporary directory.
    Temp,
    /// A literal path (absolute) or the workspace itself.
    Path(String),
    /// Not known (read from a file, built from another command).
    Unknown,
}

/// The value of an assignment word's right side.
fn value_of(text: &str, values: &HashMap<String, Value>, cwd: Option<&str>) -> Value {
    if text.starts_with("$(mktemp") || text.starts_with("`mktemp") {
        return Value::Temp;
    }
    // The working folder, the repository's root, the script's own folder: the workspace.
    if matches!(text, "$(pwd)" | "$PWD" | "${PWD}")
        || text.starts_with("$(git rev-parse --show-toplevel")
        || text.starts_with("$(dirname \"$0\")")
        || text.starts_with("$(dirname $0)")
        || text.starts_with("$(cd \"$(dirname \"$0\")\"")
        || text.starts_with("$(cd $(dirname $0)")
    {
        return cwd.map_or(Value::Unknown, |cwd| Value::Path(cwd.to_owned()));
    }
    match place(text, values, cwd) {
        Place::Temp => Value::Temp,
        Place::Workspace => Value::Path(expand(text, values, cwd).unwrap_or_default()),
        _ => Value::Unknown,
    }
}

/// `word` with a leading variable put in by its known value; none when it is not known.
fn expand(word: &str, values: &HashMap<String, Value>, cwd: Option<&str>) -> Option<String> {
    let Some(reference) = word.strip_prefix('$') else {
        return Some(word.to_owned());
    };
    let (name, rest) = match reference.strip_prefix('{') {
        Some(braced) => braced.split_once('}')?,
        None => reference.split_at(
            reference
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(reference.len()),
        ),
    };
    if rest.contains('$') {
        return None;
    }
    let base = match name {
        "PWD" | "OLDPWD" | "HOME" => return None,
        "TMPDIR" => "/tmp/__tmpdir__".to_owned(),
        _ => match values.get(name)? {
            Value::Temp => "/tmp/__mktemp__".to_owned(),
            Value::Path(path) => path.clone(),
            Value::Unknown => return None,
        },
    };
    let _ = cwd;
    Some(format!("{base}{rest}"))
}

/// Where `word` lands.
fn place(word: &str, values: &HashMap<String, Value>, cwd: Option<&str>) -> Place {
    let word = word.trim_end_matches('/');
    if matches!(
        word,
        "/dev/null" | "/dev/stdout" | "/dev/stderr" | "/dev/stdin" | "/dev/tty"
    ) {
        return Place::Device;
    }
    if word.contains(['`', '~']) || word.contains("$(") {
        return Place::Other;
    }
    let Some(word) = expand(word, values, cwd) else {
        return Place::Other;
    };
    if word.contains('$') {
        return Place::Other;
    }
    // A glob counts by the folder it expands in: its last step only, past a fixed folder
    // (`todo_*.py`, `/tmp/backup-rotate-test.*`); a wildcard in a folder step may reach anywhere.
    if let Some(wildcard) = word.find(['*', '?', '[']) {
        if word[wildcard..].contains('/') {
            return Place::Other;
        }
        let folder = &word[..word[..wildcard].rfind('/').map_or(0, |slash| slash + 1)];
        let name = &word[folder.len()..];
        if name.trim_start_matches(['*', '?']).is_empty() && folder.starts_with('/') {
            // `/tmp/*`: the whole temporary directory.
            return Place::Other;
        }
        return match place(
            if folder.is_empty() {
                "."
            } else {
                folder.trim_end_matches('/')
            },
            values,
            cwd,
        ) {
            Place::Temp => Place::Temp,
            Place::Workspace => Place::Workspace,
            _ if folder.is_empty() => Place::Relative,
            _ => Place::Other,
        };
    }
    // A Windows path (`C:/Users/…/AppData/Local/Temp/…`) is absolute too, not where the shell
    // is (#285).
    if word.starts_with('/') || crate::check::absolute_path(&word) {
        let path = crate::check::normalize_path(&word);
        // The workspace first: a project checked out under `/tmp` is no scratch.
        if cwd.is_some_and(|cwd| crate::check::under(&path, cwd)) {
            return Place::Workspace;
        }
        // Nor is a folder that holds the workspace (`/tmp/proj` from `/tmp/proj/app`): removing
        // or moving it takes the workspace with it (review of #294).
        if cwd.is_some_and(|cwd| crate::check::under(cwd, &path)) {
            return Place::Other;
        }
        if withhuman_common::grade::temp_path(&path) {
            return Place::Temp;
        }
        return Place::Other;
    }
    if word.is_empty() || word.split('/').any(|step| step == "..") || word.starts_with('-') {
        return Place::Other;
    }
    Place::Relative
}

/// A simple command: its words, the operator after it, the operators before it, and whether it
/// stands in a function's body.
type Simple = (Vec<String>, Option<Op>, Vec<Op>, bool);

/// Read-only git subcommands, which change nothing wherever they run.
const READING_GIT: &[&str] = &[
    "status",
    "log",
    "diff",
    "show",
    "rev-parse",
    "ls-files",
    "blame",
    "grep",
];

/// Words that start a compound command or a part of one and are not a program.
const KEYWORDS: &[&str] = &[
    "if", "then", "else", "elif", "while", "until", "do", "!", "time",
];
/// Words that close a compound command (what follows them can only be redirects).
const CLOSERS: &[&str] = &["fi", "done", "esac"];

/// Whether a shell command writes only in temporary directories: see
/// [`crate::provenance::only_scratch_work`], which it reads for.
pub fn only_scratch_work(command: &str, cwd: Option<&str>, known: &str) -> bool {
    scratch_reading(command, cwd, known).unwrap_or(false)
}

/// Programs that only read and print, run anywhere without writing a file of their own: their
/// output goes where a redirect sends it, which is checked as any other write.
const READERS: &[&str] = &[
    "echo",
    "printf",
    "cat",
    "head",
    "tail",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "wc",
    "sort",
    "uniq",
    "cut",
    "tr",
    "diff",
    "cmp",
    "comm",
    "ls",
    "stat",
    "file",
    "test",
    "[",
    "[[",
    "true",
    "false",
    ":",
    "sleep",
    "date",
    "pwd",
    "basename",
    "dirname",
    "realpath",
    "readlink",
    "which",
    "type",
    "printenv",
    "id",
    "whoami",
    "hostname",
    "uname",
    "exit",
    "return",
    "export",
    "local",
    "readonly",
    "unset",
    "shift",
    "wait",
    "jq",
    "column",
    "tac",
    "nl",
    "md5sum",
    "sha256sum",
    "shasum",
    "od",
    "xxd",
    "hexdump",
];
/// `find` options that write or run something.
const FIND_ACTIONS: &[&str] = &[
    "-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls",
];
/// Keywords after which a command is a condition: its failure stops no `set -e`.
const CONDITIONS: &[&str] = &["if", "elif", "while", "until", "!"];

/// [`only_scratch_work`], or the line of this file where the reading gave up (for tracing a
/// command that was not taken for scratch work).
fn scratch_reading(command: &str, cwd: Option<&str>, known: &str) -> Result<bool, u32> {
    let Some(tokens) = lex(command) else {
        return Err(line!());
    };
    let cwd = cwd.map(crate::check::normalize_path);
    let cwd = cwd.as_deref();
    let known = known.to_lowercase();
    let values = variables(&tokens, cwd);

    // Variables every assignment of which is a fresh `mktemp`: a folder this very command made,
    // which a `cd` into cannot miss (short of `mktemp` itself failing).
    let mut fresh: Vec<String> = Vec::new();
    for token in &tokens {
        if let Token::Word(word) = token {
            if let Some((name, value)) = word.split_once('=') {
                if values.get(name) == Some(&Value::Temp)
                    && (value.starts_with("$(mktemp -d") || value.starts_with("`mktemp -d"))
                    && !fresh.iter().any(|known| known == name)
                {
                    fresh.push(name.to_owned());
                }
            }
        }
    }

    // The simple commands, each with the operator after it, those before it, and whether it
    // stands in a function's body, which runs where it is called.
    let mut commands: Vec<Simple> = Vec::new();
    let mut functions: Vec<String> = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut before: Vec<Op> = Vec::new();
    let mut braces: Vec<bool> = Vec::new();
    let mut function_next = false;
    let mut index = 0;
    while index < tokens.len() {
        match &tokens[index] {
            Token::Word(word) => {
                // `name() {`: a function definition, read where it stands.
                if words.is_empty()
                    && matches!(tokens.get(index + 1), Some(Token::Op(Op::OpenParen)))
                    && matches!(tokens.get(index + 2), Some(Token::Op(Op::CloseParen)))
                {
                    functions.push(word.clone());
                    index += 3;
                    function_next = true;
                    continue;
                }
                if words.is_empty() && word == "function" {
                    if let Some(Token::Word(name)) = tokens.get(index + 1) {
                        functions.push(name.clone());
                    }
                    index += 2;
                    function_next = true;
                    continue;
                }
                words.push(word.clone());
            }
            Token::Op(op) => {
                let in_function = braces.iter().any(|function| *function);
                if !words.is_empty() {
                    commands.push((
                        std::mem::take(&mut words),
                        Some(*op),
                        std::mem::take(&mut before),
                        in_function,
                    ));
                }
                match op {
                    Op::OpenBrace => braces.push(std::mem::take(&mut function_next)),
                    Op::CloseBrace => {
                        braces.pop();
                    }
                    _ => {}
                }
                before.push(*op);
            }
        }
        index += 1;
    }
    if !words.is_empty() {
        let in_function = braces.iter().any(|function| *function);
        commands.push((words, None, before, in_function));
    }

    let mut in_temp = false;
    // A `cd` that may have failed with the shell going on: past its `&&` chain, the shell may be
    // where it started.
    let mut fragile = false;
    let mut errexit = false;
    // What a subshell changes ends with it.
    let mut stack: Vec<(bool, bool, bool)> = Vec::new();
    let mut wrote = false;
    for (position, (words, after, before, in_function)) in commands.iter().enumerate() {
        // The operator before the one being read, to tell a line continued after `&&`; only an
        // operator right before it continues a line: words in between end it.
        let mut last_op: Option<Op> = None;
        for op in before {
            let continued =
                *op == Op::Newline && matches!(last_op, Some(Op::And | Op::Or | Op::Pipe));
            last_op = Some(*op);
            if continued {
                continue;
            }
            match op {
                Op::OpenParen => {
                    if stack.len() >= MAX_DEPTH {
                        return Err(line!());
                    }
                    stack.push((in_temp, fragile, errexit));
                }
                Op::CloseParen => {
                    (in_temp, fragile, errexit) = stack.pop().unwrap_or((false, false, false));
                }
                Op::Semi | Op::Newline | Op::Or if fragile => {
                    in_temp = false;
                    fragile = false;
                }
                _ => {}
            }
        }
        // Keywords and assignments ahead of the program.
        let mut words: &[String] = words;
        let mut condition = false;
        while let Some(first) = words.first() {
            let assignment = first.split_once('=').is_some_and(|(name, _)| {
                !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            });
            if CONDITIONS.contains(&first.as_str()) {
                condition = true;
            }
            if KEYWORDS.contains(&first.as_str()) || assignment {
                words = &words[1..];
            } else {
                break;
            }
        }
        // A function's body runs where it is called: in the temporary directory only when the
        // `cd` there cannot have failed unnoticed.
        let here = in_temp && !(*in_function && fragile);
        let scratch = |word: &str, in_temp: bool| match place(word, &values, cwd) {
            Place::Temp | Place::Device => true,
            Place::Relative => in_temp,
            Place::Workspace | Place::Other => false,
        };
        // Redirects, wherever they stand (`> out cmd` too), and a here-document.
        let mut plain: Vec<&str> = Vec::new();
        let mut here_doc = false;
        let mut iter = words.iter();
        while let Some(word) = iter.next() {
            if word == HERE_DOC {
                here_doc = true;
                continue;
            }
            let bare = word.trim_start_matches(|c: char| c.is_ascii_digit());
            let bare = bare.strip_prefix('&').unwrap_or(bare);
            if let Some(target) = bare.strip_prefix(">>").or_else(|| bare.strip_prefix('>')) {
                if target.starts_with('&') {
                    continue;
                }
                let target = if target.is_empty() {
                    match iter.next() {
                        Some(next) => next.as_str(),
                        None => return Err(line!()),
                    }
                } else {
                    target
                };
                if !scratch(target, here) {
                    return Err(line!());
                }
                wrote = true;
            } else if bare == "<" {
                iter.next();
            } else if !bare.starts_with('<') {
                plain.push(word.as_str());
            }
        }
        let Some((&verb, args)) = plain.split_first() else {
            continue;
        };
        if verb == "for" || CLOSERS.contains(&verb) {
            continue;
        }
        let operands: Vec<&str> = args
            .iter()
            .copied()
            .filter(|word| !word.starts_with('-'))
            .collect();
        let next_is_exit = || {
            commands.get(position + 1).is_some_and(|(next, _, _, _)| {
                matches!(next.first().map(String::as_str), Some("exit" | "return"))
            })
        };
        // A function defined here runs where it is called: only where the shell surely is in
        // the temporary directory.
        // Within the `&&` chain of a `cd`, the `cd` has succeeded; past it, `in_temp` is off.
        if functions.iter().any(|name| name == verb) {
            if !here {
                return Err(line!());
            }
            continue;
        }
        match verb {
            "cd" | "pushd" => {
                let [target] = operands.as_slice() else {
                    return Err(line!());
                };
                let root = matches!(
                    target.trim_end_matches('/'),
                    "/tmp" | "/private/tmp" | "/var/tmp" | "$TMPDIR" | "${TMPDIR}"
                );
                match place(target, &values, cwd) {
                    Place::Temp => {}
                    _ if root => {}
                    Place::Relative if here => {}
                    Place::Workspace => {
                        in_temp = false;
                        fragile = false;
                        continue;
                    }
                    _ => return Err(line!()),
                }
                if matches!(after, Some(Op::Pipe | Op::Background)) {
                    return Err(line!());
                }
                // `cd "$T"` into a folder `T=$(mktemp -d)` just made.
                let made = target
                    .strip_prefix('$')
                    .map(|name| name.trim_start_matches('{').trim_end_matches('}'))
                    .is_some_and(|name| fresh.iter().any(|known| known == name));
                match after {
                    _ if made => fragile = false,
                    Some(Op::Or) if next_is_exit() => fragile = false,
                    // A failed `cd` in an `&&` list stops the list, not the shell, `set -e` or
                    // not: what follows the list may run where the shell started.
                    Some(Op::And) => fragile = true,
                    Some(Op::Semi | Op::Newline) | None if errexit && !condition => {
                        fragile = false;
                    }
                    // `cd /tmp/x; rm -rf *`: a failed `cd` runs the rest here.
                    _ => return Err(line!()),
                }
                in_temp = true;
            }
            "popd" => return Err(line!()),
            "set" => {
                let mut words = args.iter().peekable();
                while let Some(arg) = words.next() {
                    let on = arg.starts_with('-');
                    if !(on || arg.starts_with('+')) || arg.starts_with("--") {
                        continue;
                    }
                    if arg[1..] == *"o" {
                        if words.peek().is_some_and(|name| **name == "errexit") {
                            errexit = on;
                        }
                    } else if arg[1..].contains('e') {
                        errexit = on;
                    }
                }
            }
            "trap" => {
                // Its command runs at exit: whatever it deletes must be scratch.
                let Some(handler) = args.first() else {
                    continue;
                };
                let Some(inner) = lex(handler) else {
                    return Err(line!());
                };
                let mut inner_words = Vec::new();
                for token in inner {
                    match token {
                        Token::Word(word) => inner_words.push(word),
                        Token::Op(_) => {
                            if !handler_scratch(&inner_words, &values, cwd) {
                                return Err(line!());
                            }
                            inner_words.clear();
                        }
                    }
                }
                if !handler_scratch(&inner_words, &values, cwd) {
                    return Err(line!());
                }
            }
            "cp" | "mv" | "install" | "ln" | "rsync" => {
                let Some((target, sources)) = operands.split_last() else {
                    return Err(line!());
                };
                if !scratch(target, here)
                    || (verb == "mv" && !sources.iter().all(|source| scratch(source, here)))
                {
                    return Err(line!());
                }
                wrote = true;
            }
            "rm" | "rmdir" | "mkdir" | "touch" | "chmod" | "tee" | "truncate" => {
                let targets: Vec<&str> = if verb == "chmod" {
                    operands.iter().skip(1).copied().collect()
                } else {
                    operands.clone()
                };
                if targets.is_empty() && verb != "tee" {
                    return Err(line!());
                }
                if !targets.iter().all(|target| scratch(target, here)) {
                    return Err(line!());
                }
                wrote = true;
            }
            "tar" => {
                // Creating or extracting writes where the shell is, to its `-f` file and into its
                // `-C` folder: every path it names must be scratch.
                let mode = args.first().copied().unwrap_or_default();
                let writes = mode.trim_start_matches('-').contains(['c', 'x', 'r', 'u']);
                if writes {
                    if !here || !operands.iter().all(|operand| scratch(operand, here)) {
                        return Err(line!());
                    }
                    wrote = true;
                }
            }
            "sed" | "perl" => {
                let in_place = args
                    .iter()
                    .any(|word| word.starts_with("-i") || word.starts_with("-pi"));
                if in_place {
                    let files = edited_files(args);
                    if files.is_empty() || !files.iter().all(|file| scratch(file, here)) {
                        return Err(line!());
                    }
                    wrote = true;
                } else if verb == "perl" {
                    // Any other perl runs code.
                    return Err(line!());
                }
            }
            "find" => {
                if args.iter().any(|word| FIND_ACTIONS.contains(word)) {
                    return Err(line!());
                }
            }
            "git" => {
                let mut rest: &[&str] = args;
                let mut dir_scratch = here;
                loop {
                    match rest.first().copied() {
                        Some("-c") => rest = rest.get(2..).unwrap_or(&[]),
                        Some("-C") => {
                            let Some(dir) = rest.get(1) else {
                                return Err(line!());
                            };
                            dir_scratch = match place(dir, &values, cwd) {
                                Place::Temp => true,
                                Place::Relative => here,
                                _ => false,
                            };
                            rest = &rest[2..];
                        }
                        _ => break,
                    }
                }
                let sub = rest.first().copied().unwrap_or_default();
                if matches!(
                    sub,
                    "push" | "fetch" | "pull" | "clone" | "submodule" | "remote"
                ) {
                    return Err(line!());
                }
                if !READING_GIT.contains(&sub) {
                    if !dir_scratch {
                        return Err(line!());
                    }
                    wrote = true;
                }
            }
            _ if verb.ends_with("/pip")
                || verb.ends_with("/pip3")
                || verb == "pip"
                || verb == "pip3" =>
            {
                let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
                if !pip_into_scratch(verb, &args, &values, cwd, &known) {
                    return Err(line!());
                }
                wrote = true;
            }
            _ if (verb.starts_with("python")
                || verb.ends_with("/python")
                || verb.ends_with("/python3"))
                && args.first() == Some(&"-m")
                && matches!(args.get(1), Some(&("venv" | "virtualenv" | "pip"))) =>
            {
                if args.get(1) == Some(&"pip") {
                    let args: Vec<String> = args[1..].iter().map(|arg| (*arg).to_owned()).collect();
                    if !pip_into_scratch(verb, &args, &values, cwd, &known) {
                        return Err(line!());
                    }
                } else {
                    let Some(dir) = args.iter().skip(2).find(|word| !word.starts_with('-')) else {
                        return Err(line!());
                    };
                    if !scratch(dir, here) {
                        return Err(line!());
                    }
                }
                wrote = true;
            }
            _ if READERS.contains(&verb) => {}
            _ => {
                // A program run (a script, an interpreter, a build or test tool): it may write
                // anything, so only where the shell surely is in the temporary directory, on
                // files there, and never on code it reads from a here-document (`python3 - <<EOF`)
                // or a path it is handed past the temporary directory.
                if !here || here_doc {
                    return Err(line!());
                }
                let paths = std::iter::once(verb).chain(args.iter().map(|arg| {
                    // `--output=/work/x`: the value of an option is a path too.
                    arg.split_once('=').map_or(*arg, |(_, value)| value)
                }));
                for path in paths {
                    if path.starts_with('-') {
                        continue;
                    }
                    if path.contains('/') && !scratch(path, here) {
                        return Err(line!());
                    }
                }
            }
        }
    }
    Ok(wrote)
}

/// Whether shell code (a command line, or a script's body) writes and moves only within the
/// workspace and temporary directories, read by its structure: a word naming a place past them
/// (`/srv/other`, `~/.ssh`, `../..`), a write, delete or `cd` into a place not known (`rm -rf
/// "$TARGET"`) is not. A variable whose value is not known may be read from, printed or passed on:
/// `echo "exit=$?"`, `cd "$TMP"` after `TMP=$(mktemp -d)`, `cd "$REPO_ROOT"` after
/// `REPO_ROOT="$(git rev-parse --show-toplevel)"` all stay. The word-by-word check took any `$`
/// for a place past the workspace, so the run reliefs of #214 held for no script that used one
/// (#220). Paths keep their case, and a redirect counts wherever it stands (`> "$OUT" cmd`). What
/// the code sends or reads of secrets is [`crate::provenance::code_reaches_out`]'s.
pub fn stays_local(code: &str, cwd: Option<&str>) -> bool {
    let Some((tokens, docs)) = lex_with_docs(code) else {
        return false;
    };
    let cwd = cwd.map(crate::check::normalize_path);
    let cwd = cwd.as_deref();
    let values = variables(&tokens, cwd);
    let local = |word: &str| {
        matches!(
            place(word, &values, cwd),
            Place::Temp | Place::Workspace | Place::Device | Place::Relative
        )
    };
    // Every word that names an absolute place must name one of these, read or written.
    let named = |word: &str| {
        if word == HERE_DOC {
            return true;
        }
        let word = word.trim_start_matches(|c: char| c.is_ascii_digit() || c == '&');
        let word = word.trim_start_matches(['>', '<']);
        if word.starts_with('~') || word.split('/').any(|step| step == "..") {
            return false;
        }
        match expand(word, &values, cwd) {
            Some(path) if path.starts_with('/') => local(word),
            _ => true,
        }
    };
    // The here-documents handed to each command, in order.
    let mut docs = docs.iter();
    let mut check = |words: &[String]| -> bool {
        let bodies: Vec<&String> = words
            .iter()
            .filter(|word| *word == HERE_DOC)
            .filter_map(|_| docs.next())
            .collect();
        // Redirect targets, wherever they stand; the rest is the command.
        let mut plain: Vec<usize> = Vec::new();
        let mut index = 0;
        while index < words.len() {
            let word = &words[index];
            index += 1;
            if word == HERE_DOC {
                continue;
            }
            let bare = word.trim_start_matches(|c: char| c.is_ascii_digit());
            let bare = bare.strip_prefix('&').unwrap_or(bare);
            if let Some(target) = bare.strip_prefix(">>").or_else(|| bare.strip_prefix('>')) {
                if target.starts_with('&') {
                    continue;
                }
                let target = if target.is_empty() {
                    let Some(next) = words.get(index) else {
                        return false;
                    };
                    index += 1;
                    next.as_str()
                } else {
                    target
                };
                if !local(target) {
                    return false;
                }
            } else if bare == "<" {
                index += 1;
            } else if !bare.starts_with('<') {
                plain.push(index - 1);
            }
        }
        // Keywords and assignments ahead of the program.
        let mut rest: &[usize] = &plain;
        while let Some(&first) = rest.first() {
            let first = words[first].as_str();
            let assignment = first.split_once('=').is_some_and(|(name, _)| {
                !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            });
            if KEYWORDS.contains(&first) || assignment {
                rest = &rest[1..];
            } else {
                break;
            }
        }
        // A program run by its installed path (`"/Applications/Google Chrome.app/…/Google
        // Chrome" --headless …`, `/usr/bin/sed -i …`) is that program, as its bare name is: the
        // path names where it is installed, not a place it writes to (#313). It is judged by its
        // name below.
        let program = rest
            .first()
            .map(|&first| words[first].as_str())
            .filter(|verb| system_program(verb));
        let name_of = |verb: &'_ str| -> String {
            match program {
                Some(path) => path.rsplit('/').next().unwrap_or(path).to_owned(),
                None => verb.to_owned(),
            }
        };
        // The script of a `sed` step and the pattern of a `grep` one are text to match, not a
        // place: `sed -n '/<script>/,/<\/script>/p' index.html` names no folder `/<script>` (#313).
        // A sed script that may read or write a file of its own (`/x/w /Users/u/.zshrc`, `r
        // /etc/passwd`) is checked as a path still.
        let texts: Vec<usize> = match rest.split_first() {
            Some((&verb, args)) => {
                let name = name_of(&words[verb]);
                let sed = matches!(name.as_str(), "sed" | "gsed");
                if sed || matches!(name.as_str(), "grep" | "egrep" | "fgrep" | "rg") {
                    let shown: Vec<&str> = args.iter().map(|&at| words[at].as_str()).collect();
                    script_and_files(&shown)
                        .0
                        .into_iter()
                        .map(|position| args[position])
                        .filter(|&at| !(sed && sed_names_file(&words[at])))
                        .collect()
                } else {
                    Vec::new()
                }
            }
            None => Vec::new(),
        };
        if !words.iter().enumerate().all(|(at, word)| {
            (program.is_some() && rest.first() == Some(&at)) || texts.contains(&at) || named(word)
        }) {
            return false;
        }
        if bodies.iter().any(|body| {
            !reads_out_body(rest.first().map(|&first| words[first].as_str()))
                && !body_stays_local(body, &values, cwd)
        }) {
            return false;
        }
        let Some((&verb, args)) = rest.split_first() else {
            return true;
        };
        let verb = words[verb].as_str();
        let args: Vec<&str> = args.iter().map(|&at| words[at].as_str()).collect();
        let verb = match program {
            Some(path) => path.rsplit('/').next().unwrap_or(path),
            None => verb,
        };
        let operands: Vec<&str> = args
            .iter()
            .copied()
            .filter(|word| !word.starts_with('-'))
            .collect();
        match verb {
            "cd" | "pushd" => match operands.as_slice() {
                [target] => {
                    local(target)
                        || matches!(
                            target.trim_end_matches('/'),
                            "/tmp" | "/private/tmp" | "/var/tmp"
                        )
                }
                _ => false,
            },
            "popd" => false,
            "cp" | "mv" | "install" | "ln" | "rsync" => {
                operands.last().is_some_and(|target| local(target))
                    && (verb != "mv" || operands.iter().all(|operand| local(operand)))
            }
            "rm" | "rmdir" | "mkdir" | "touch" | "tee" | "truncate" | "unlink" | "shred" => {
                operands.iter().all(|target| local(target))
            }
            "chmod" | "chown" => operands.iter().skip(1).all(|target| local(target)),
            "sed" | "perl" | "gsed"
                if args
                    .iter()
                    .any(|w| w.starts_with("-i") || w.starts_with("-pi")) =>
            {
                edited_files(&args).iter().all(|file| local(file))
            }
            // A program held in a variable (`"$C" --headless …`) may be any program, `rm` too:
            // what it is handed must be local, as a deletion's operands are.
            _ if verb.starts_with('$') => operands.iter().all(|operand| local(operand)),
            _ => true,
        }
    };
    let mut words: Vec<String> = Vec::new();
    for token in tokens {
        match token {
            Token::Word(word) => words.push(word),
            Token::Op(_) => {
                if !check(&words) {
                    return false;
                }
                words.clear();
            }
        }
    }
    check(&words)
}

/// Folders programs are installed in: a program run by a path under one is the program its name
/// says, not a place the command reaches.
const PROGRAM_FOLDERS: &[&str] = &[
    "/Applications/",
    "/System/Applications/",
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/local/bin/",
    "/bin/",
    "/sbin/",
    "/opt/homebrew/bin/",
    "/opt/local/bin/",
    "/snap/bin/",
];

/// Whether `word` is a program's installed path (see [`PROGRAM_FOLDERS`]).
fn system_program(word: &str) -> bool {
    PROGRAM_FOLDERS
        .iter()
        .any(|folder| word.starts_with(folder))
        && !word.split('/').any(|step| step == "..")
        && !word.contains(['$', '`', '*', '?'])
}

/// The files a `sed -i` or `perl -pi` step edits in place, from its arguments: the script (the
/// first operand, or each `-e`/`-f` argument) is no file, nor is the empty suffix BSD `sed -i ''`
/// takes. `sed -i '' 's/(c.mt||0)\*(c.stops.length-1)/…/' index.html` read its script as a file,
/// a glob reaching past the workspace (#313).
fn edited_files<'a>(args: &[&'a str]) -> Vec<&'a str> {
    script_and_files(args)
        .1
        .into_iter()
        .map(|position| args[position])
        .collect()
}

/// Where in the arguments of a `sed`, `perl` or `grep` step its script text stands (the first
/// operand, or each `-e` argument) and where its files do. A `-f` file holds the script: it is
/// neither, and stays a path to check. The empty suffix of BSD `sed -i ''` is neither.
fn script_and_files(args: &[&str]) -> (Vec<usize>, Vec<usize>) {
    let mut scripts = Vec::new();
    let mut files = Vec::new();
    let mut script_given = false;
    let mut options = true;
    let mut at = 0;
    while at < args.len() {
        let arg = args[at];
        at += 1;
        if options && arg == "--" {
            options = false;
            continue;
        }
        if options && arg.starts_with("--") && arg.len() > 2 {
            let text = matches!(arg, "--expression" | "--regexp");
            let joined = arg.starts_with("--expression=") || arg.starts_with("--regexp=");
            if joined {
                scripts.push(at - 1);
            }
            if text && at < args.len() {
                scripts.push(at);
            }
            if text || arg == "--file" {
                at += 1;
            }
            script_given |= text || joined || arg == "--file" || arg.starts_with("--file=");
            continue;
        }
        if options && arg.starts_with('-') && arg.len() > 1 {
            // A cluster of short options, letter by letter: `-n`, `-ne 's/…/'`, `-e's/…/'` (the
            // script joined to its `e`, review of #314), `-i.bak` (all past `i` is the suffix).
            let letters: Vec<char> = arg[1..].chars().collect();
            for (index, letter) in letters.iter().enumerate() {
                let last = index + 1 == letters.len();
                match letter {
                    'i' => {
                        if arg == "-i" && args.get(at) == Some(&"") {
                            at += 1;
                        }
                        break;
                    }
                    'e' | 'f' => {
                        script_given = true;
                        if last {
                            if *letter == 'e' && at < args.len() {
                                scripts.push(at);
                            }
                            at += 1;
                        } else if *letter == 'e' {
                            scripts.push(at - 1);
                        }
                        break;
                    }
                    _ => {}
                }
            }
            continue;
        }
        if arg.is_empty() {
            continue;
        }
        if !script_given {
            script_given = true;
            scripts.push(at - 1);
            continue;
        }
        files.push(at - 1);
    }
    (scripts, files)
}

/// Whether a sed script may name a file it reads or writes: a `r`, `R`, `w` or `W` (a command, or
/// the `w` flag of `s///`) followed by a path. Read loosely: `s/new/old/` reads as one too, and is
/// then only checked as a path, as before.
fn sed_names_file(script: &str) -> bool {
    let chars: Vec<char> = script.chars().collect();
    chars.iter().enumerate().any(|(at, c)| {
        matches!(c, 'r' | 'R' | 'w' | 'W')
            && chars[at + 1..]
                .iter()
                .find(|next| !next.is_whitespace())
                .is_some_and(|next| matches!(next, '/' | '~' | '$' | '.'))
    })
}

/// Whether a here-document handed to `verb` is text it reads out or stores, not code it runs:
/// what `cat`, `tee` and the other readers are given is checked where they write it.
fn reads_out_body(verb: Option<&str>) -> bool {
    verb.is_some_and(|verb| verb == "tee" || READERS.contains(&verb))
}

/// Folders past the workspace a program's code reaching for is no work of the workspace: home,
/// the system's settings, other volumes.
const OUTSIDE_FOLDERS: &[&str] = &[
    "/Users", "/home", "/root", "/etc", "/var", "/private", "/Library", "/System", "/usr", "/opt",
    "/bin", "/sbin", "/Volumes", "/mnt", "/srv", "/boot",
];

/// Whether the code of a here-document a program runs (`python3 - <<'EOF'`) names no place past
/// the workspace and temporary directories: no home (`~/`, `$HOME`, `expanduser`), no path under
/// [`OUTSIDE_FOLDERS`] that is not the workspace's own, no Windows path of another place. The
/// shell never reads a body, so `python3 - <<'EOF'` writing `/Users/u/.zshrc` was read as staying
/// in the workspace; its relative paths (`p='index.html'`) are the workspace's. A path built at
/// run time is not seen: [`crate::provenance::code_reaches_out`] reads the body for that.
fn body_stays_local(body: &str, values: &HashMap<String, Value>, cwd: Option<&str>) -> bool {
    let lower = body.to_ascii_lowercase();
    if [
        "~/",
        "~\\",
        "$home",
        "${home}",
        "expanduser",
        "homedir",
        "path.home",
        "userprofile",
        "getpwuid",
    ]
    .iter()
    .any(|mark| lower.contains(mark))
    {
        return false;
    }
    body.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '\'' | '"' | '`' | '(' | ')' | ',' | ';' | '=' | '[' | ']' | '{' | '}' | '<' | '>'
            )
    })
    .all(|token| {
        let token = token.trim_end_matches([':', '.']);
        let reaches = if token.starts_with('/') {
            OUTSIDE_FOLDERS.iter().any(|folder| {
                token
                    .strip_prefix(folder)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            })
        } else {
            // A Windows path (`C:/Users/…`); a word that starts with a backslash is an escape
            // (`\n`), not a path.
            !token.starts_with('\\') && crate::check::absolute_path(token)
        };
        !reaches
            || matches!(
                place(token, values, cwd),
                Place::Temp | Place::Workspace | Place::Device
            )
    })
}

/// What every variable of `tokens` holds: the same kind of value at every assignment, or not
/// known. An assignment after a keyword (`then OUT=out`) counts; a variable `read` sets or a loop
/// header names may hold anything (review of #228).
fn variables(tokens: &[Token], cwd: Option<&str>) -> HashMap<String, Value> {
    let mut values: HashMap<String, Value> = HashMap::new();
    let mut at_start = true;
    for token in tokens {
        match token {
            Token::Op(_) => at_start = true,
            Token::Word(word) => {
                let assignment = word.split_once('=').filter(|(name, _)| {
                    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                });
                match assignment {
                    Some((name, value)) if at_start => {
                        let value = value_of(value, &values, cwd);
                        let merged = match values.get(name) {
                            Some(old) if *old != value => Value::Unknown,
                            _ => value,
                        };
                        values.insert(name.to_owned(), merged);
                    }
                    _ if matches!(word.as_str(), "export" | "local" | "readonly" | "declare")
                        || KEYWORDS.contains(&word.as_str()) => {}
                    _ => at_start = false,
                }
            }
        }
    }
    for (index, token) in tokens.iter().enumerate() {
        let Token::Word(verb) = token else {
            continue;
        };
        match verb.as_str() {
            "read" | "mapfile" | "readarray" => {
                for next in &tokens[index + 1..] {
                    let Token::Word(name) = next else {
                        break;
                    };
                    if !name.starts_with('-') {
                        values.insert(name.clone(), Value::Unknown);
                    }
                }
            }
            "for" | "select" => {
                if let Some(Token::Word(name)) = tokens.get(index + 1) {
                    values.insert(name.clone(), Value::Unknown);
                }
            }
            _ => {}
        }
    }
    values
}

/// Whether one command of a `trap` handler writes only scratch: a delete of temporary paths, or
/// nothing at all.
fn handler_scratch(words: &[String], values: &HashMap<String, Value>, cwd: Option<&str>) -> bool {
    let Some(verb) = words.first().map(String::as_str) else {
        return true;
    };
    match verb {
        "rm" | "rmdir" => words[1..]
            .iter()
            .filter(|word| !word.starts_with('-'))
            .all(|word| matches!(place(word, values, cwd), Place::Temp)),
        _ => !crate::check::writes_file(&words.join(" ")),
    }
}

/// Whether a `pip … install` step installs into a virtual environment under a temporary path, from
/// a requirements file or of packages `known` names.
fn pip_into_scratch(
    verb: &str,
    args: &[String],
    values: &HashMap<String, Value>,
    cwd: Option<&str>,
    known: &str,
) -> bool {
    let Some(bin) = verb.rsplit_once("/bin/").map(|(env, _)| env) else {
        return false;
    };
    if place(bin, values, cwd) != Place::Temp {
        return false;
    }
    let args: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .skip_while(|word| *word == "pip")
        .collect();
    let Some(("install", rest)) = args.split_first().map(|(first, rest)| (*first, rest)) else {
        return !args.contains(&"install");
    };
    let mut packages = Vec::new();
    let mut iter = rest.iter();
    while let Some(word) = iter.next() {
        match *word {
            "-r" | "--requirement" | "-c" | "--constraint" => {
                if iter.next().is_none() {
                    return false;
                }
            }
            "-e" | "--editable" | "-i" | "--index-url" | "--extra-index-url" | "-f"
            | "--find-links" | "--target" | "-t" | "--prefix" | "--root" | "--user" => {
                return false;
            }
            word if word.starts_with('-') => {}
            word => packages.push(word),
        }
    }
    packages.iter().all(|package| {
        let name: String = package
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();
        !name.is_empty()
            && !package.contains(['/', ':'])
            && known
                .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
                .any(|word| word == name)
    })
}
