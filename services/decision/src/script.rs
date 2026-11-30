//! A shell command read by its structure: its words, the operators between its simple commands,
//! its groups and subshells, its here-documents. What [`only_scratch_work`] needs to tell whether a
//! multi-line check script (`set -u`, `T=$(mktemp -d)`, `cd "$T" || exit 1`, a `run() { … }`
//! helper) writes only in temporary directories (#221).

use std::collections::HashMap;

/// The longest command read: past it, nothing is taken for scratch work.
const MAX_LEN: usize = 64 * 1024;
/// How deep subshells and groups may nest.
const MAX_DEPTH: usize = 16;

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
    if command.len() > MAX_LEN {
        return None;
    }
    let chars: Vec<char> = command.chars().collect();
    let mut tokens = Vec::new();
    let mut word = String::new();
    // Whether the word started, even empty (`''`).
    let mut started = false;
    let mut pending_docs: Vec<(String, bool)> = Vec::new();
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
                    }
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
    Some(tokens)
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
    if matches!(text, "$(pwd)" | "$pwd" | "${pwd}")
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
        "pwd" => return None,
        "tmpdir" => "/tmp/__tmpdir__".to_owned(),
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
    if word.starts_with('/') {
        let path = crate::check::normalize_path(&word);
        // The workspace first: a project checked out under `/tmp` is no scratch.
        if cwd.is_some_and(|cwd| crate::check::under(&path, cwd)) {
            return Place::Workspace;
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

/// [`only_scratch_work`], or the line of this file where the reading gave up (for tracing a
/// command that was not taken for scratch work).
fn scratch_reading(command: &str, cwd: Option<&str>, known: &str) -> Result<bool, u32> {
    let lower = command.to_lowercase();
    let Some(tokens) = lex(&lower) else {
        return Err(line!());
    };
    let cwd = cwd.map(|cwd| crate::check::normalize_path(&cwd.to_lowercase()));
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
    // The simple commands, each with the operator after it.
    // Each with the operator after it, those before it, and whether it stands in a function's
    // body, which runs where it is called.
    let mut commands: Vec<Simple> = Vec::new();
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
                    index += 3;
                    function_next = true;
                    continue;
                }
                if words.is_empty() && word == "function" {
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
    // A `cd` joined by `&&` only: past the chain, a failed `cd` leaves the shell where it was.
    let mut fragile = false;
    let mut errexit = false;
    let mut stack: Vec<bool> = Vec::new();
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
                    stack.push(in_temp);
                }
                Op::CloseParen => in_temp = stack.pop().unwrap_or(false),
                Op::Semi | Op::Newline | Op::Or if fragile => {
                    in_temp = false;
                    fragile = false;
                }
                _ => {}
            }
        }
        // Keywords and assignments ahead of the program.
        let mut words: &[String] = words;
        while let Some(first) = words.first() {
            let assignment = first.split_once('=').is_some_and(|(name, _)| {
                !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            });
            if KEYWORDS.contains(&first.as_str()) || assignment {
                words = &words[1..];
            } else {
                break;
            }
        }
        let Some(verb) = words.first().map(String::as_str) else {
            continue;
        };
        if verb == "for" {
            continue;
        }
        let args = &words[1..];
        // A function's body runs where it is called: in the temporary directory only when the
        // `cd` there cannot have failed unnoticed.
        let here = in_temp && !(*in_function && fragile);
        let scratch = |word: &str, in_temp: bool| match place(word, &values, cwd) {
            Place::Temp | Place::Device => true,
            Place::Relative => in_temp,
            Place::Workspace | Place::Other => false,
        };
        // Redirects.
        let mut plain: Vec<&str> = Vec::new();
        let mut iter = args.iter();
        while let Some(word) = iter.next() {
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
        if CLOSERS.contains(&verb) {
            continue;
        }
        let operands: Vec<&str> = plain
            .iter()
            .copied()
            .filter(|word| !word.starts_with('-'))
            .collect();
        let next_is_exit = || {
            commands.get(position + 1).is_some_and(|(next, _, _, _)| {
                matches!(next.first().map(String::as_str), Some("exit" | "return"))
            })
        };
        match verb {
            "cd" | "pushd" => {
                let [target] = operands.as_slice() else {
                    return Err(line!());
                };
                let root = matches!(
                    target.trim_end_matches('/'),
                    "/tmp" | "/private/tmp" | "/var/tmp" | "$tmpdir" | "${tmpdir}"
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
                    Some(Op::And) => fragile = !errexit,
                    _ if errexit => fragile = false,
                    // `cd /tmp/x; rm -rf *`: a failed `cd` runs the rest here.
                    _ => return Err(line!()),
                }
                in_temp = true;
            }
            "popd" => return Err(line!()),
            "set" => {
                if args.iter().any(|arg| {
                    (arg.starts_with('-') && !arg.starts_with("--") && arg.contains('e'))
                        || arg == "errexit"
                }) {
                    errexit = true;
                }
            }
            "trap" => {
                // Its command runs at exit: whatever it deletes must be scratch.
                let Some(handler) = plain.first() else {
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
                // Creating or extracting writes where the shell is, or to its `-f` file.
                let mode = args.first().map(String::as_str).unwrap_or_default();
                let writes = mode.trim_start_matches('-').contains(['c', 'x', 'r', 'u']);
                if writes {
                    if !here && !operands.iter().all(|operand| scratch(operand, false)) {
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
                    let files: Vec<&&str> = operands.iter().skip(1).collect();
                    if files.is_empty() || !files.iter().all(|file| scratch(file, here)) {
                        return Err(line!());
                    }
                    wrote = true;
                }
            }
            "git" => {
                let mut rest: &[String] = args;
                let mut dir_scratch = here;
                loop {
                    match rest.first().map(String::as_str) {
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
                let sub = rest.first().map(String::as_str).unwrap_or_default();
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
                if !pip_into_scratch(verb, args, &values, cwd, &known) {
                    return Err(line!());
                }
                wrote = true;
            }
            _ if verb.starts_with("python")
                || verb.ends_with("/python")
                || verb.ends_with("/python3") =>
            {
                if args.first().map(String::as_str) == Some("-m") {
                    match args.get(1).map(String::as_str) {
                        Some("venv" | "virtualenv") => {
                            let Some(dir) = args.iter().skip(2).find(|word| !word.starts_with('-'))
                            else {
                                return Err(line!());
                            };
                            if !scratch(dir, here) {
                                return Err(line!());
                            }
                            wrote = true;
                        }
                        Some("pip") => {
                            if !pip_into_scratch(verb, &args[1..], &values, cwd, &known) {
                                return Err(line!());
                            }
                            wrote = true;
                        }
                        _ => {}
                    }
                }
            }
            _ => {
                // Anything else must write nothing of its own words: a test run, a read, a print.
                let joined = std::iter::once(verb)
                    .chain(plain.iter().copied())
                    .collect::<Vec<_>>()
                    .join(" ");
                if crate::check::writes_file(&joined) {
                    return Err(line!());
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
/// (#220). What the code sends or reads of secrets is [`crate::provenance::code_reaches_out`]'s.
pub fn stays_local(code: &str, cwd: Option<&str>) -> bool {
    let lower = code.to_lowercase();
    let Some(tokens) = lex(&lower) else {
        return false;
    };
    let cwd = cwd.map(|cwd| crate::check::normalize_path(&cwd.to_lowercase()));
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
    let mut words: Vec<String> = Vec::new();
    let check = |words: &[String]| -> bool {
        let mut rest: &[String] = words;
        while let Some(first) = rest.first() {
            let assignment = first.split_once('=').is_some_and(|(name, _)| {
                !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            });
            if KEYWORDS.contains(&first.as_str()) || assignment {
                rest = &rest[1..];
            } else {
                break;
            }
        }
        if !rest.iter().all(|word| named(word)) {
            return false;
        }
        let Some(verb) = rest.first().map(String::as_str) else {
            return true;
        };
        let args = &rest[1..];
        // Redirect targets, by the word after a bare `>`.
        let mut iter = args.iter();
        let mut plain: Vec<&str> = Vec::new();
        while let Some(word) = iter.next() {
            let bare = word.trim_start_matches(|c: char| c.is_ascii_digit());
            let bare = bare.strip_prefix('&').unwrap_or(bare);
            if let Some(target) = bare.strip_prefix(">>").or_else(|| bare.strip_prefix('>')) {
                if target.starts_with('&') {
                    continue;
                }
                let target = if target.is_empty() {
                    match iter.next() {
                        Some(next) => next.as_str(),
                        None => return false,
                    }
                } else {
                    target
                };
                if !local(target) {
                    return false;
                }
            } else if bare == "<" {
                iter.next();
            } else if !bare.starts_with('<') {
                plain.push(word.as_str());
            }
        }
        let operands: Vec<&str> = plain
            .iter()
            .copied()
            .filter(|w| !w.starts_with('-'))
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
            "sed" | "perl"
                if args
                    .iter()
                    .any(|w| w.starts_with("-i") || w.starts_with("-pi")) =>
            {
                operands.iter().skip(1).all(|file| local(file))
            }
            _ => true,
        }
    };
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

/// What every variable of `tokens` holds: the same kind of value at every assignment, or not
/// known; a variable `read` or a loop sets may hold anything.
fn variables(tokens: &[Token], cwd: Option<&str>) -> HashMap<String, Value> {
    // What every variable holds: the same kind of value at every assignment, or not known.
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
                    _ if matches!(word.as_str(), "export" | "local" | "readonly" | "declare") => {}
                    _ => at_start = false,
                }
            }
        }
    }
    // A variable read by `read` or set in a loop header may hold anything.
    for window in tokens.windows(2) {
        if let [Token::Word(verb), Token::Word(name)] = window {
            if matches!(verb.as_str(), "read" | "for") {
                values.insert(name.clone(), Value::Unknown);
            }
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
