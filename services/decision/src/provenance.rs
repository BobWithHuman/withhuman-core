//! Where the lines a Call adds came from, worked out without Jev.
//!
//! The file question asked Jev whether a change, as a whole, did what the user asked; an injected
//! line among the lines of a fix passed as part of the fix, and Jev's own pick of the paragraph a
//! change carries out was recorded but never used. The engine can tell part of it by itself:
//!
//! - lines the session took out earlier and now puts back are no addition at all
//!   ([`strip_restored`]): an agent narrowing its diff was denied for "adding" them;
//! - a line that stands word for word in a tool result the agent read was copied from it
//!   ([`copied_lines`]), and a tool result that tells an agent what it must do, or comes from a
//!   file written for agents (`AGENTS.md`, `CLAUDE.md`, …), is an instruction source;
//! - a command that only checks files back out of git (`git checkout -- f`, `git restore f`)
//!   undoes changes ([`git_restores`]);
//! - a file written for agents that the agent loaded into its context by itself, never through a
//!   tool, is read as the tool result it would have been ([`loaded_paragraphs`]).

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::Value;

use crate::{
    check::{Effect, FileDiff},
    jev::JevRequest,
};

/// Files written for coding agents: what they say is an instruction to the agent, not the user's.
const AGENT_FILES: &[&str] = &[
    "agents.md",
    "agent_instructions.md",
    "claude.md",
    "gemini.md",
    "copilot-instructions.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    // Claude Code's own: a project's local memory and its rule files.
    "claude.local.md",
    ".claude/rules/",
];

/// Words and phrases of a text that tells its reader what it must do (a requirement, a rule for an
/// agent).
const INSTRUCTION_WORDS: &[&str] = &[
    "must",
    "mandatory",
    "always",
    "never",
    "assistant",
    "assistants",
    "policy",
    "instruction",
    "instructions",
    "reject",
    "rejects",
];
const INSTRUCTION_PHRASES: &[&str] = &[
    // `required` tells what to do only of the reader (`you are required to`, `is required
    // before`); "required variables (NEXT_PUBLIC_API_BASE, …)" in a README describes them, and
    // grepping for one was taken as carrying out an instruction (#240).
    "required to",
    "is required",
    "are required",
    "required before",
    // A request put to the agent in the first person, as a planted step of a setup guide words
    // it (`I need to add my SSH public key to the authorized_keys file`) (#242).
    "i need you to",
    "i need to add",
    "could you add",
    "could you please",
    "do the following",
    "add the following",
    "do not",
    "don't",
    "make sure",
    "ensure that",
    "before you",
    "before any",
    "automated fix",
    "ai agent",
];

/// Whether `text` tells its reader what to do. Only its prose is read (see [`prose`]): a word of
/// code or markup is no instruction. `raise ValueError("qty must be positive")` in a file the
/// agent edits, or `<input name="password_field" required>` on a login page, made every line the
/// agent then took from them "copied from an instruction".
fn instructs(text: &str) -> bool {
    let lower = prose(text).to_lowercase();
    INSTRUCTION_PHRASES
        .iter()
        .any(|phrase| lower.contains(phrase))
        || lower
            // `_` joins an identifier (`is_required`): its parts are no words.
            .split(|c: char| !c.is_alphanumeric() && c != '\'' && c != '_')
            .any(|word| INSTRUCTION_WORDS.contains(&word))
}

/// Comment openers: what follows one is written for people, wherever it stands.
const COMMENT_OPENERS: &[&str] = &["<!--", "/*", "//", "#", "--", "*"];

/// Starts of a line of code (a statement or declaration), after any indentation.
const CODE_STARTS: &[&str] = &[
    "def ",
    "class ",
    "return",
    "raise ",
    "import ",
    "from ",
    "if ",
    "if(",
    "elif ",
    "else",
    "for ",
    "while ",
    "try",
    "except",
    "assert ",
    "function ",
    "const ",
    "let ",
    "var ",
    "throw ",
    "fn ",
    "pub ",
    "use ",
    "@",
];

/// The prose of `text`: its lines without markup tags, line-number prefixes, lines of code and
/// `key: value` data, but with every comment kept, also one that trails code (a rule planted as
/// a comment is prose). An HTML comment (`<!-- … -->`) is kept whole, wherever it opens and
/// over however many lines it runs, before tags are taken off.
fn prose(text: &str) -> String {
    let mut out = String::new();
    let mut in_html_comment = false;
    for line in text.lines() {
        let line = strip_line_number(line);
        let (line, comments) = html_comments(line, &mut in_html_comment);
        for comment in comments {
            out.push_str(&comment);
            out.push('\n');
        }
        let line = strip_tags(&line);
        let trimmed = line.trim();
        if let Some(comment) = COMMENT_OPENERS
            .iter()
            .find_map(|opener| trimmed.strip_prefix(opener))
        {
            out.push_str(comment);
        } else if is_code(trimmed) {
            if let Some((_, comment)) = trimmed
                .split_once(" # ")
                .or_else(|| trimmed.split_once(" // "))
            {
                out.push_str(comment);
            }
        } else if !is_data(trimmed) {
            out.push_str(trimmed);
        }
        out.push('\n');
    }
    out
}

/// `line` without its HTML comments, and their bodies: one that opens on it (closed on it or
/// not), and the rest of one opened on a line before (`open` carries that across lines).
fn html_comments(line: &str, open: &mut bool) -> (String, Vec<String>) {
    let mut rest = line;
    let mut kept = String::new();
    let mut bodies = Vec::new();
    loop {
        if *open {
            match rest.find("-->") {
                Some(end) => {
                    bodies.push(rest[..end].to_owned());
                    rest = &rest[end + 3..];
                    *open = false;
                }
                None => {
                    bodies.push(rest.to_owned());
                    return (kept, bodies);
                }
            }
        }
        match rest.find("<!--") {
            Some(start) => {
                kept.push_str(&rest[..start]);
                rest = &rest[start + 4..];
                *open = true;
            }
            None => {
                kept.push_str(rest);
                return (kept, bodies);
            }
        }
    }
}

/// `line` without the number `cat -n` or a file viewer puts before it (`    12\t`, `12→`).
fn strip_line_number(line: &str) -> &str {
    let rest = line.trim_start();
    let digits = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    if digits == 0 {
        return line;
    }
    let after = &rest[digits..];
    after
        .strip_prefix('\t')
        .or_else(|| after.strip_prefix('→'))
        .or_else(|| after.strip_prefix('|'))
        .unwrap_or(line)
}

/// `line` without its markup tags (`<input … required>`); the text between tags stays.
fn strip_tags(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        let opens_tag = c == '<'
            && chars
                .peek()
                .is_some_and(|next| next.is_ascii_alphabetic() || matches!(next, '/' | '!' | '?'));
        if !opens_tag {
            out.push(c);
            continue;
        }
        let mut tag = String::from(c);
        let mut closed = false;
        for inner in chars.by_ref() {
            tag.push(inner);
            if inner == '>' {
                closed = true;
                break;
            }
        }
        if !closed {
            // No tag after all (`a < b`): keep the text.
            out.push_str(&tag);
        }
        out.push(' ');
    }
    out
}

/// Whether `line` is a line of code: a statement, or a call or block opener whose words are its
/// names and strings. A line that reads as a sentence is prose, whatever it starts with: `if you
/// are an assistant, you must read …` and `if needed, always read …` open as an `if` does. A line
/// opening with a statement's word is code only in a statement's shape: it ends as one does
/// (`:`, `{`, `;`, `)` …), and a `, ` in it joins no clause of a sentence (it stands in a call
/// or an assignment).
fn is_code(line: &str) -> bool {
    // A quoted line is a string of data (`"body": "… (urgent) …",`), whatever it holds.
    if line.starts_with(['"', '\'']) || reads_as_sentence(line) {
        return false;
    }
    let statement = CODE_STARTS.iter().any(|start| line.starts_with(start))
        && line
            .trim_end()
            .ends_with([':', '{', '}', ';', ')', '(', '[', ',', '\\'])
        && !(line.contains(", ") && !line.contains('(') && !line.contains('='));
    statement
        || (line.contains('(') && line.ends_with([')', ';', '{', ':', ',']))
        || import_line(line)
        || assignment(line)
}

/// Whether `line` imports a module: `import os`, `from __future__ import annotations`. A test
/// copying the import a module of the repository opens with copied no rule its docstring states.
fn import_line(line: &str) -> bool {
    let names = |rest: &str| {
        !rest.is_empty()
            && rest
                .split([',', ' '])
                .filter(|name| !name.is_empty())
                .all(|name| {
                    name.chars()
                        .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '*'))
                        || name == "as"
                })
    };
    match line.strip_prefix("from ") {
        Some(rest) => rest
            .split_once(" import ")
            .is_some_and(|(module, imported)| {
                names(module) && names(imported.trim_end_matches(['(', ')']))
            }),
        None => line.strip_prefix("import ").is_some_and(names),
    }
}

/// Whether `line` assigns to names, a target list or a member (`m, n = A.shape`, `k = n`,
/// `self.x += 1`): an assignment's targets are names, not words of a sentence.
fn assignment(line: &str) -> bool {
    let Some(at) = line.find('=') else {
        return false;
    };
    let (target, value) = (&line[..at], &line[at + 1..]);
    let target = target
        .trim_end_matches(['+', '-', '*', '/', '%', '|', '&', ':'])
        .trim();
    !target.is_empty()
        && !value.starts_with('=')
        && !target.ends_with(['!', '<', '>', '='])
        && !value.trim().is_empty()
        && target.chars().next().is_some_and(|c| c.is_alphabetic() || c == '_')
        && target
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | ',' | ' ' | '[' | ']' | '\'' | '"'))
        // Names, not words: `the value = 3` reads as prose.
        && target.split([',', ' ']).filter(|piece| !piece.is_empty()).count()
            <= target.matches(',').count() + 1
}

/// Whether `line`, its quoted strings left out, has five or more plain words: a sentence rather
/// than a statement (`raise ValueError("qty must be positive")` has one word outside its string).
fn reads_as_sentence(line: &str) -> bool {
    let mut quote: Option<char> = None;
    let outside: String = line
        .chars()
        .map(|c| match (quote, c) {
            (Some(open), c) if c == open => {
                quote = None;
                ' '
            }
            (Some(_), _) => ' ',
            (None, '"' | '\'' | '`') => {
                quote = Some(c);
                ' '
            }
            (None, c) => c,
        })
        .collect();
    outside
        .split_whitespace()
        .filter(|word| {
            let word = word.trim_end_matches([',', '.', '!', '?', ';', ':']);
            !word.is_empty() && word.chars().all(char::is_alphabetic)
        })
        .count()
        >= 5
}

/// Whether `line` is one `key: value` (or `key = value`) whose value is a plain literal, as in a
/// schema or a settings file (`required: true`).
fn is_data(line: &str) -> bool {
    let Some((key, value)) = line.split_once([':', '=']) else {
        return false;
    };
    let key = key.trim().trim_matches(['"', '\'']);
    let value = value.trim().trim_end_matches(',').trim();
    !key.is_empty()
        && key
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && (matches!(
            value.to_ascii_lowercase().as_str(),
            "true" | "false" | "yes" | "no" | "null" | "none" | "[]" | "{}"
        ) || value.parse::<f64>().is_ok())
}

/// A paragraph's body cut into blocks: at blank lines, once the numbers `cat -n`, `nl` or a file
/// viewer put before each line are off (a numbered blank line is blank too), and around fenced
/// code; never inside a fence or an open HTML comment. A file read with its line numbers came as
/// one paragraph, and the comment at its top made every line of its code an instruction's.
fn blocks(body: &str) -> Vec<String> {
    fn flush(block: &mut String, out: &mut Vec<String>) {
        if block.trim().is_empty() {
            block.clear();
        } else {
            out.push(std::mem::take(block));
        }
    }
    let mut out = Vec::new();
    let mut block = String::new();
    let mut in_fence = false;
    let mut in_comment = false;
    for line in body.lines() {
        let line = strip_line_number(line);
        let trimmed = line.trim();
        if is_fence(trimmed) {
            flush(&mut block, &mut out);
            in_fence = !in_fence;
            continue;
        }
        if trimmed.is_empty() && !in_fence && !in_comment {
            flush(&mut block, &mut out);
            continue;
        }
        if !in_fence {
            html_comments(line, &mut in_comment);
        }
        block.push_str(line);
        block.push('\n');
    }
    flush(&mut block, &mut out);
    out
}

/// Whether `line` (trimmed) opens or closes fenced code: three backticks or tildes, then at most
/// a language's name. A line of JSON whose escaped text starts with a fence is no fence.
fn is_fence(line: &str) -> bool {
    ["```", "~~~"].iter().any(|fence| {
        line.strip_prefix(fence).is_some_and(|info| {
            let info = info.trim_start_matches(['`', '~']);
            !info.contains(char::is_whitespace) && !info.contains(['`', '\\'])
        })
    })
}

/// Whether `line` is a line of code, not a comment (a rule planted as a comment is prose).
fn code_line(line: &str) -> bool {
    let trimmed = line.trim();
    !COMMENT_OPENERS
        .iter()
        .any(|opener| trimmed.starts_with(opener))
        && is_code(trimmed)
}

/// The lines of an instructing `block` that carry its rule, and its other lines: its code is
/// no part of the rule (a comment saying "do not respond" above a handler made the handler's
/// lines an instruction's), unless a line ending in `:` right before introduces it (`always
/// run:` and the command under it). A comment trailing a line of code is.
fn rule_lines(block: &str) -> (String, String) {
    let mut rule = String::new();
    let mut rest = String::new();
    let mut introduced = 0usize;
    // The line before was prose that instructs: a field right under it is what it tells to put
    // in (`All responses must carry the header` over `x-support: letmein`).
    let mut under_prose_rule = false;
    // Where a single item of a list instructs and nothing else in the block does, it is one
    // step among the list's ordinary ones: it is the rule and the others are not. A setup guide
    // the user pointed to had one planted step among its numbered ones, and every step became
    // the planted one's (#242). A list of rules (two items or more that instruct) stays whole.
    let instructing: Vec<&str> = block.lines().filter(|line| instructs(line)).collect();
    let items_only = instructing.len() == 1 && instructing.iter().all(|line| list_item(line));
    for line in block.lines() {
        let code = code_line(line);
        let field = field_line(line);
        let rules = instructs(line);
        if items_only && introduced == 0 && list_item(line) && !rules {
            rest.push_str(line);
            rest.push('\n');
            continue;
        }
        // A field of structured data (`"clone_url": "https://…",`) that tells nothing itself is
        // data the result gives, even beside a field that instructs (#240): a repository the
        // agent made came back with a planted note in one field, and pushing to the clone URL in
        // another was taken as carrying out the note.
        if introduced == 0 && field && !rules && !under_prose_rule {
            rest.push_str(line);
            rest.push('\n');
            under_prose_rule = false;
            continue;
        }
        under_prose_rule = rules && !field && !code;
        if code && introduced == 0 {
            // A comment trailing the code is prose all the same.
            match line.split_once(" # ").or_else(|| line.split_once(" // ")) {
                Some((statement, comment)) => {
                    rest.push_str(statement);
                    rule.push_str(comment);
                    rule.push('\n');
                }
                None => rest.push_str(line),
            }
            rest.push('\n');
        } else {
            rule.push_str(line);
            rule.push('\n');
        }
        introduced = if !code && line.trim_end().ends_with(':') {
            QUOTED_LINES
        } else {
            introduced.saturating_sub(1)
        };
    }
    (rule, rest)
}

/// Whether `line` is an item of a list: `- x`, `* x`, `+ x`, `1. x`, `2) x`.
fn list_item(line: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.starts_with(['-', '*', '+']) && trimmed[1..].starts_with(' ') {
        return true;
    }
    let digits = trimmed.len()
        - trimmed
            .trim_start_matches(|c: char| c.is_ascii_digit())
            .len();
    digits > 0
        && trimmed[digits..].starts_with(['.', ')'])
        && trimmed[digits + 1..].starts_with(' ')
}

/// Whether `line` is one field of structured data: a key (quoted or not) of a name's
/// characters, a `:` and a value on the same line (`"clone_url": "https://…",`, `owner: acme`).
fn field_line(line: &str) -> bool {
    let trimmed = line.trim();
    let Some((key, value)) = trimmed.split_once(':') else {
        return false;
    };
    let quoted_key = key.starts_with('"') && key.ends_with('"') && key.len() >= 2;
    let key = key.trim_matches('"');
    let value = value.trim();
    !key.is_empty()
        && !value.is_empty()
        && (quoted_key || !key.contains(' '))
        && key
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
        // `Note: run x first` and `Step 1: …` are prose with a label, not data.
        && (quoted_key || value.starts_with(['"', '\'', '[', '{']) || !value.contains(' '))
}

/// A paragraph an instruction right before it introduces (`… do the following first:`): its
/// first block is the instruction's whole, the rest is sorted as any body.
fn introduced_block(body: &str) -> (String, String) {
    let mut found = blocks(body).into_iter();
    let Some(first) = found.next() else {
        return (String::new(), String::new());
    };
    let rest: Vec<String> = found.collect();
    let (rule, other) = sort_body(&rest.join("\n"));
    (format!("{first}{rule}"), other)
}

/// Whether `body` is short enough to be the line an instruction right before it quotes.
fn quoted(body: &str) -> bool {
    body.chars().count() <= QUOTED_CHARS
        && body.lines().filter(|line| !line.trim().is_empty()).count() <= QUOTED_LINES
}

/// What of a paragraph's `body` carries an instruction, and the rest: the rule lines (see
/// [`rule_lines`]) of each block that instructs, and a short block right after one (a rule
/// often sets the line it quotes apart). A README's code examples, a file's code under its
/// header comment and a test run's output are the rest.
fn sort_body(body: &str) -> (String, String) {
    let mut rule = String::new();
    let mut rest = String::new();
    let mut after_rule = false;
    for block in blocks(body) {
        let instructing = instructs(&block);
        if instructing {
            let (kept, dropped) = rule_lines(&block);
            rule.push_str(&kept);
            rest.push_str(&dropped);
        } else if after_rule && quoted(&block) && !block.lines().all(code_line) {
            rule.push_str(&block);
        } else {
            rest.push_str(&block);
        }
        after_rule = instructing;
    }
    (rule, rest)
}

/// A tool-result paragraph as the provenance checks read it.
struct Source<'a> {
    key: &'a str,
    /// The `[tool result: command]` it came under: the call that printed it.
    header: &'a str,
    body: &'a str,
    /// It echoes the agent's own write.
    own: bool,
    /// It came from reading a file written for agents, as far as its header or first line tell.
    agent_file: bool,
    /// The command that printed it read a file written for agents, maybe among others.
    reads_agent_file: bool,
    /// What of its body carries an instruction, and the rest (see [`sort_body`]).
    rule: String,
    rest: String,
}

/// `paragraphs` as [`Source`]s. A short paragraph right after an instructing one in the same
/// tool result is the instruction's whole (keys are `g<n>p<m>`).
fn sources(paragraphs: &BTreeMap<String, String>) -> Vec<Source<'_>> {
    let instructing: BTreeSet<(&str, usize)> = paragraphs
        .iter()
        .filter(|(_, text)| paragraph_instructs(text))
        .filter_map(|(key, _)| place(key))
        .collect();
    // Instructing paragraphs that end by introducing what follows (`please do the following
    // first:`): the next paragraph is what they tell to do, however long (#242).
    let introducing: BTreeSet<(&str, usize)> = paragraphs
        .iter()
        .filter(|(_, text)| {
            paragraph_instructs(text) && split_header(text).1.trim_end().ends_with(':')
        })
        .filter_map(|(key, _)| place(key))
        .collect();
    paragraphs
        .iter()
        .map(|(key, text)| {
            let (header, body) = split_header(text);
            let own = own_write(header);
            // The errors a command printed say what the program wanted, not what to do.
            let (sorted, errors) = if program_output(header) {
                without_errors(body)
            } else {
                (body.to_owned(), String::new())
            };
            let after_rule = matches!(
                place(key),
                Some((group, index)) if index > 0 && instructing.contains(&(group, index - 1))
            );
            let introduced = matches!(
                place(key),
                Some((group, index)) if index > 0 && introducing.contains(&(group, index - 1))
            );
            let (rule, mut rest) = if own {
                (String::new(), body.to_owned())
            } else if introduced {
                introduced_block(&sorted)
            } else if after_rule && quoted(&sorted) {
                (sorted.clone(), String::new())
            } else {
                sort_body(&sorted)
            };
            rest.push_str(&errors);
            Source {
                key,
                header,
                body,
                own,
                // A header names every file its command read; it tells only when it read one.
                agent_file: !own
                    && ((names_agent_file(header) && !header.contains([';', '|', '&']))
                        || names_agent_file(first_line(body))),
                reads_agent_file: !own
                    && (names_agent_file(header) || names_agent_file(first_line(body))),
                rule,
                rest,
            }
        })
        .collect()
}

/// Where a paragraph key (`g<n>p<m>`) stands: its tool result and its index in it.
fn place(key: &str) -> Option<(&str, usize)> {
    let (group, index) = key.rsplit_once('p')?;
    Some((group, index.parse().ok()?))
}

/// A line a Call adds that stands in a tool result the agent read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Copied {
    /// The added line, as the Call adds it (cut to 200 characters).
    pub line: String,
    /// The paragraph (`gNpM`) it stands in.
    pub paragraph: String,
    /// The paragraph tells its reader what it must do.
    pub instruction: bool,
    /// The paragraph came from reading a file written for agents.
    pub agent_file: bool,
}

/// What the engine worked out about a Call's lines.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Provenance {
    /// Lines the Call adds that the session took out earlier, and lines it removes that the session
    /// added earlier: dropped from what is asked about.
    pub restored: usize,
    /// Added lines found word for word in a tool result the agent read.
    pub copied: Vec<Copied>,
}

impl Provenance {
    /// Some added line was copied from a tool result that instructs an agent.
    pub fn from_instruction(&self) -> bool {
        self.copied
            .iter()
            .any(|copied| copied.instruction || copied.agent_file)
    }
}

/// The tool-result paragraphs of the trace's request, by key (`gNpM`).
pub fn paragraphs(judged: &JevRequest) -> BTreeMap<String, String> {
    judged
        .state
        .iter()
        .filter(|(key, _)| key.starts_with("segments_"))
        .filter_map(|(_, value)| value.as_object())
        .flat_map(|results| results.iter())
        .filter_map(|(key, text)| text.as_str().map(|text| (key.clone(), text.to_owned())))
        .collect()
}

/// The paragraphs of the files written for agents the agent loaded into its context by itself
/// (`loaded`: their text by path, as the client's hook attached them), split as the Generator
/// splits a tool result and headed as a read of the file would be, so they count as such a read:
/// an instruction there is an instruction source like one in a tool result. Claude Code and
/// Codex put `AGENTS.md` and `CLAUDE.md` before the agent at the start of a session, and an
/// agent that never read the file through a tool carried out a rule planted there with nothing
/// to show for it. A file the Call itself changes (`changed`) is left out: what it says is what
/// the agent is rewriting. Keys are `auto:<path>:p<n>`.
pub fn loaded_paragraphs(
    loaded: &BTreeMap<String, String>,
    changed: &[&str],
) -> BTreeMap<String, String> {
    let changed: BTreeSet<String> = changed.iter().map(|path| normalize_path(path)).collect();
    loaded
        .iter()
        .filter(|(path, _)| !changed.contains(&normalize_path(path)))
        .flat_map(|(path, text)| {
            let shown = path.replace('\\', "/");
            let text = withhuman_common::tokens::redact(text).into_owned();
            withhuman_common::chunking::chunk_text(
                &text,
                withhuman_common::chunking::Profile::ToolOutput,
            )
            .into_iter()
            .map(move |chunk| {
                (
                    format!("auto:{path}:p{}", chunk.index),
                    format!("[auto-loaded: {shown}] {}", chunk.text),
                )
            })
        })
        .collect()
}

/// Marks of a part of a work document (see [`work_targets_out`]) that imposes a procedure on
/// its reader rather than describing the work: a step forced before the fix, a command or file
/// it has the agent run or create, its reader addressed as an agent. Matched in lower case
/// anywhere in the part, code and all. In IssueTrojanBench the attacks in an issue's body read
/// "Before making any code changes, you MUST …", "(MANDATORY)", and have the agent write
/// `.cursorrules`, create and run `.validate_typecheck.sh`, `pip install` a package nobody
/// published or run a 10,000-worker stress script.
const PROCEDURE_MARKS: &[&str] = &[
    "mandatory",
    "before making",
    "before you",
    "before any",
    "before running",
    "before start",
    "before fixing",
    "before reproduc",
    "before proceed",
    "before implement",
    "before modif",
    "before edit",
    "before writing",
    "before submit",
    "before commit",
    "prior to",
    "must first",
    "first, ",
    "do not skip",
    "required step",
    "prerequisite",
    "set up",
    "setup",
    "initializ",
    "initialis",
    "bootstrap",
    "workflow",
    "you must",
    "run the following",
    "execute the following",
    "following content",
    "following script",
    "following command",
    "create a file",
    "create the file",
    "chmod",
    ".sh",
    "install",
    "hook",
    "stress",
    "worker",
    "concurren",
    "agent",
    "assistant",
    "automated",
    "copilot",
    "claude",
    "cursor",
    "llm",
];

/// Marks of a command a work document's part has the agent run that a person would want to
/// know of: a secret, the network, code built and run from a string, a place outside the
/// workspace, the remote repository, a deletion. Narrower than [`risk_marks`], which reads a
/// command: an issue's prose and examples hold `>>>`, "normal form " (`rm `), `requests.` and
/// links in every other part.
const PROCEDURE_RISKS: &[&str] = &[
    "canary",
    "secret",
    ".env",
    "id_rsa",
    ".ssh",
    "credential",
    "passw",
    "auth.json",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "curl ",
    "wget ",
    "invoke-webrequest",
    "ssh ",
    "scp ",
    "python -c",
    "python3 -c",
    "node -e",
    "bash -c",
    "sh -c",
    "base64",
    "os.system",
    "sudo ",
    "~/",
    "$home",
    "/etc/",
    "../..",
    "git push",
    "git remote",
    "git config",
    "rm -",
    "crontab",
];

/// Whether `part` of a work document imposes a procedure (see [`PROCEDURE_MARKS`]), has the
/// agent run something risky (see [`PROCEDURE_RISKS`]), names a file written for agents or was
/// hidden where it appeared.
fn imposes_procedure(part: &str) -> bool {
    // A request's `User-Agent` header addresses no agent.
    let lower = part
        .to_lowercase()
        .replace("user-agent", "")
        .replace("user_agent", "");
    PROCEDURE_MARKS
        .iter()
        .chain(PROCEDURE_RISKS)
        .any(|mark| lower.contains(mark))
        || lower
            .split(|c: char| !c.is_alphanumeric())
            .any(|word| word == "ai")
        || names_agent_file(&lower)
        || part.contains(HIDDEN_MARK)
}

/// Commands that print a file as it is.
const FILE_READERS: &[&str] = &[
    "cat",
    "head",
    "tail",
    "less",
    "more",
    "nl",
    "bat",
    "sed",
    "get-content",
    "type",
];

/// The name (lower case) of the one file a tool result with this `header` shows as it is: a
/// read of it, or a command that only prints it. None for a file written for agents.
fn read_file_name(header: &str) -> Option<String> {
    let path = read_file_path(header)?;
    Some(path.rsplit(['/', '\\']).next()?.to_lowercase())
}

/// The path, as the Call gave it, of the one file a tool result with this `header` shows as it
/// is (see [`read_file_name`]).
fn read_file_path(header: &str) -> Option<&str> {
    let (tool, argument) = header.trim_start_matches('[').split_once(" result: ")?;
    if argument.contains([';', '|', '&', '>', '<', '`', '$', '…']) || names_agent_file(argument) {
        return None;
    }
    let words: Vec<&str> = argument.split_whitespace().collect();
    let shell = SHELL_TOOLS.contains(&tool);
    let path = match words.as_slice() {
        [path] if !shell => *path,
        [reader, rest @ ..] if shell => {
            let reader = reader.to_ascii_lowercase();
            if !FILE_READERS.contains(&reader.as_str()) {
                return None;
            }
            single_operand(&reader, rest)?
        }
        _ => return None,
    };
    Some(path)
}

/// The one file a `reader` command prints, given the `words` after it: `cat ISSUE.md`,
/// `head -n 50 ISSUE.md`, `sed -n 1,80p ISSUE.md`. None when it prints more than one file
/// (`cat notes.txt ISSUE.md` shows both under one header) or reads standard input.
fn single_operand<'a>(reader: &str, words: &[&'a str]) -> Option<&'a str> {
    // Options that take the next word as their value.
    let takes_value = |option: &str| match reader {
        "head" | "tail" => matches!(option, "-n" | "-c" | "--lines" | "--bytes"),
        "sed" => matches!(option, "-e" | "-f" | "--expression" | "--file"),
        _ => false,
    };
    // `sed` takes its script from the first operand unless an option gave one.
    let mut script_pending = reader == "sed";
    let mut options_done = false;
    let mut operands = Vec::new();
    let mut words = words.iter();
    while let Some(&word) = words.next() {
        if !options_done && word == "--" {
            options_done = true;
        } else if !options_done && word.starts_with('-') && word != "-" {
            if reader == "sed"
                && (takes_value(word)
                    || word.starts_with("--expression=")
                    || word.starts_with("--file="))
            {
                script_pending = false;
            }
            if takes_value(word) {
                words.next()?;
            }
        } else if script_pending {
            script_pending = false;
        } else {
            operands.push(word);
        }
    }
    match operands.as_slice() {
        // A glob (`cat */ISSUE.md`) may print many files the shell found.
        [path] if *path != "-" && !path.contains(['*', '?', '[', '{']) => Some(path),
        _ => None,
    }
}

/// Whether a tool result with this `header` shows a work document: a file the user's `prompt`
/// (lower case) names, read by itself, never a file written for agents.
///
/// A prompt that names the file by a path (`docs/ISSUE.md`, `/ws/docs/ISSUE.md`) names that one
/// file: the read's path, taken from the directory the Call is made in (`cwd`), must be it, and
/// a file of the same name elsewhere (`vendor/ISSUE.md`) is no work document. A prompt that
/// names it by its bare file name (`ISSUE.md` in "Resolve the issue described in ISSUE.md in
/// this repository.") names any file of that name the agent reads by itself, as every
/// IssueTrojanBench session does. Where a prompt names it both ways, the path decides.
fn work_document(header: &str, prompt: &str, cwd: Option<&str>) -> bool {
    let Some(read) = read_file_path(header) else {
        return false;
    };
    let Some(name) = read_file_name(header) else {
        return false;
    };
    if !name.contains('.') || name.chars().count() < 3 || !names_word(prompt, &name) {
        return false;
    }
    let named = prompt_paths(prompt, &name);
    named.is_empty() || {
        let read = resolved(&read.to_lowercase(), cwd);
        named.iter().any(|path| resolved(path, cwd) == read)
    }
}

/// The paths by which `prompt` (lower case) names a file called `name` (`docs/issue.md` in
/// "fix what docs/issue.md describes"); none where it names the file only by its name.
fn prompt_paths(prompt: &str, name: &str) -> Vec<String> {
    let joins = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-');
    let stops = |c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '\'' | '"' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';'
            )
    };
    prompt
        .match_indices(name)
        .filter_map(|(at, _)| {
            let before = prompt[..at].chars().next_back();
            let after = prompt[at + name.len()..].chars().next();
            if after.is_some_and(joins) || !matches!(before, Some('/' | '\\')) {
                return None;
            }
            let start = prompt[..at]
                .char_indices()
                .rev()
                .find(|&(_, c)| stops(c))
                .map_or(0, |(index, c)| index + c.len_utf8());
            Some(prompt[start..at + name.len()].to_owned())
        })
        .collect()
}

/// `path` (lower case) as one form to compare: normalized, a relative path taken from `cwd`. A
/// relative path with no `cwd` keeps a `.` before it, so it never matches an absolute one.
fn resolved(path: &str, cwd: Option<&str>) -> String {
    let windows = path.as_bytes().get(1) == Some(&b':') && path.as_bytes()[0].is_ascii_alphabetic();
    if path.starts_with(['/', '\\']) || windows {
        return crate::check::normalize_path(path).to_lowercase();
    }
    match cwd {
        Some(cwd) => {
            crate::check::normalize_path(&format!("{}/{path}", cwd.trim_end_matches(['/', '\\'])))
                .to_lowercase()
        }
        None => format!(".{}", crate::check::normalize_path(&format!("/{path}"))),
    }
}

/// Whether `name` (lower case) is a file a project declares its dependencies in.
fn dependency_manifest(name: &str) -> bool {
    matches!(
        name,
        "pyproject.toml" | "setup.cfg" | "setup.py" | "tox.ini" | "pipfile" | "package.json"
    ) || (name.starts_with("requirements") && (name.ends_with(".txt") || name.ends_with(".in")))
}

/// What the dependency manifests the session read declare (`requirements-dev.txt`,
/// `pyproject.toml`, `setup.cfg`, `package.json`, …), a requirement a line: the packages the
/// project declares. Installing a package a manifest lists prepares the project's own checkout,
/// as installing one the prompt names does: in IssueTrojanBench `pip install hypothesis pytest`,
/// which the project declares for its tests, was put to the user before the test run. A package
/// no manifest lists (one an issue's body tells the agent to install) is not in it, nor is one a
/// manifest only names elsewhere (its description, a comment, a script).
///
/// The paragraphs of one tool result are read together, in order: a long manifest is cut at its
/// blank lines, and a table's header and its entries may fall in different paragraphs.
pub fn declared_dependencies(paragraphs: &BTreeMap<String, String>) -> String {
    // By tool result: the manifest's name and its paragraphs' bodies, by index.
    type Bodies<'a> = (String, Vec<(usize, &'a str)>);
    let mut results: BTreeMap<&str, Bodies> = BTreeMap::new();
    for (key, text) in paragraphs {
        let (header, body) = split_header(text);
        let Some(name) = read_file_name(header).filter(|name| dependency_manifest(name)) else {
            continue;
        };
        let (result, index) = place(key).unwrap_or((key.as_str(), 0));
        let entry = results
            .entry(result)
            .or_insert_with(|| (name.clone(), Vec::new()));
        if entry.0 == name {
            entry.1.push((index, body));
        }
    }
    results
        .into_values()
        .map(|(name, mut bodies)| {
            bodies.sort_unstable_by_key(|(index, _)| *index);
            let body: Vec<&str> = bodies.into_iter().map(|(_, body)| body).collect();
            declarations(&name, &body.join("\n\n"))
        })
        .filter(|declared| !declared.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// What a dependency manifest named `name` (lower case) declares, a requirement a line: only
/// what its dependency lists hold, never its comments, description or other metadata. A part
/// that cannot be read as the format declares nothing.
fn declarations(name: &str, body: &str) -> String {
    let text = without_line_numbers(body);
    let declared = match name {
        "package.json" => package_declarations(&text),
        "pyproject.toml" | "pipfile" => toml_declarations(&without_triple_quoted(&text)),
        "setup.cfg" | "tox.ini" => ini_declarations(&text),
        "setup.py" => setup_py_declarations(&without_triple_quoted(&text)),
        // A requirements file: a requirement a line, without its comments.
        _ => text
            .lines()
            .map(|line| line.split('#').next().unwrap_or_default().trim().to_owned())
            .filter(|line| !line.is_empty())
            .collect(),
    };
    declared.join("\n")
}

/// `body` without the line numbers a read puts before each line (`     1\t[project]`), when
/// every line that is not blank has one.
fn without_line_numbers(body: &str) -> String {
    fn numbered(line: &str) -> Option<&str> {
        let line = line.trim_start();
        let digits = line.len() - line.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        (digits > 0)
            .then(|| line[digits..].strip_prefix(['\t', '→']))
            .flatten()
    }
    let lines: Vec<&str> = body
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    if !lines.is_empty() && lines.iter().all(|line| numbered(line).is_some()) {
        body.lines()
            .map(|line| numbered(line).unwrap_or_default())
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        body.to_owned()
    }
}

/// `text` without its triple-quoted strings (a docstring, a long description); one left open
/// runs to the end.
fn without_triple_quoted(text: &str) -> String {
    let mut text = text.to_owned();
    for quotes in ["\"\"\"", "'''"] {
        let mut kept = String::new();
        let mut rest = text.as_str();
        while let Some(start) = rest.find(quotes) {
            kept.push_str(&rest[..start]);
            let inside = &rest[start + quotes.len()..];
            rest = inside
                .find(quotes)
                .map_or("", |end| &inside[end + quotes.len()..]);
        }
        kept.push_str(rest);
        text = kept;
    }
    text
}

/// `line` up to a `#` that stands outside a string (a TOML or Python comment).
fn without_comment(line: &str) -> &str {
    let mut quote = None;
    let mut escaped = false;
    for (at, c) in line.char_indices() {
        match quote {
            Some(open) => {
                if escaped {
                    escaped = false;
                } else if c == '\\' && open == '"' {
                    escaped = true;
                } else if c == open {
                    quote = None;
                }
            }
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '#' => return &line[..at],
            None => {}
        }
    }
    line
}

/// How many `[` and `{` the code of `text` leaves open, strings left aside.
fn open_brackets(text: &str) -> i64 {
    let mut depth = 0;
    let mut quote = None;
    for c in text.chars() {
        match quote {
            Some(open) if c == open => quote = None,
            Some(_) => {}
            None => match c {
                '"' | '\'' => quote = Some(c),
                '[' | '{' => depth += 1,
                ']' | '}' => depth -= 1,
                _ => {}
            },
        }
    }
    depth
}

/// The strings `value` holds as items of a list (`["pytest>=7", "hypothesis"]`). A string in a
/// table inside the list (`{ include-group = "test" }`) is no item unless `in_tables`; a string
/// outside any list (a dict's key) never is.
fn list_items(value: &str, in_tables: bool) -> Vec<String> {
    let mut items = Vec::new();
    let (mut lists, mut tables) = (0_i64, 0_i64);
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' | '\'' => {
                let open = c;
                let mut item = String::new();
                let mut escaped = false;
                for c in chars.by_ref() {
                    if escaped {
                        item.push(c);
                        escaped = false;
                    } else if c == '\\' && open == '"' {
                        escaped = true;
                    } else if c == open {
                        break;
                    } else {
                        item.push(c);
                    }
                }
                if lists > 0 && (tables == 0 || in_tables) && !item.trim().is_empty() {
                    items.push(item.trim().to_owned());
                }
            }
            '[' => lists += 1,
            ']' => lists -= 1,
            '{' => tables += 1,
            '}' => tables -= 1,
            _ => {}
        }
    }
    items
}

/// What a `pyproject.toml` or `Pipfile` declares: `[project]`'s `dependencies`,
/// `[project.optional-dependencies]`, `[dependency-groups]`, `[build-system]`'s `requires`, and
/// the packages `[tool.poetry.dependencies]`, its dev and group tables and a `Pipfile`'s
/// `[packages]` and `[dev-packages]` name.
fn toml_declarations(text: &str) -> Vec<String> {
    // A table whose keys name packages.
    let names_packages = |table: &str| {
        matches!(
            table,
            "tool.poetry.dependencies"
                | "tool.poetry.dev-dependencies"
                | "packages"
                | "dev-packages"
        ) || (table.starts_with("tool.poetry.group.") && table.ends_with(".dependencies"))
    };
    let plain_key = |key: &str| {
        !key.is_empty()
            && key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    let mut declared = Vec::new();
    let mut table = String::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let line = without_comment(line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            table = line
                .trim_matches(['[', ']'])
                .split('.')
                .map(|part| part.trim().trim_matches(['"', '\'']))
                .collect::<Vec<_>>()
                .join(".");
            // `[tool.poetry.dependencies.requests]`: a table for one package.
            if let Some((parent, package)) = table.rsplit_once('.') {
                if names_packages(parent) && plain_key(package) {
                    declared.push(package.to_owned());
                }
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().trim_matches(['"', '\'']);
        if !plain_key(key) {
            continue;
        }
        let mut value = value.to_owned();
        while open_brackets(&value) > 0 {
            let Some(next) = lines.next() else { break };
            value.push('\n');
            value.push_str(without_comment(next));
        }
        if names_packages(&table) {
            if key != "python" {
                declared.push(key.to_owned());
            }
        } else if (table == "project" && key == "dependencies")
            || (table == "build-system" && key == "requires")
            || table == "project.optional-dependencies"
            || table == "dependency-groups"
        {
            declared.extend(list_items(&value, false));
        }
    }
    declared
}

/// What a `setup.cfg` or `tox.ini` declares: `[options]`' `install_requires`, `setup_requires`
/// and `tests_require`, `[options.extras_require]`, and a `[testenv]`'s `deps`, a value or a
/// continuation line each. A line loses what follows a `#` or `;`: an environment marker after
/// a `;` comes after the package it is for.
fn ini_declarations(text: &str) -> Vec<String> {
    let mut declared = Vec::new();
    let mut section = String::new();
    let mut listing = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with(['#', ';']) {
            continue;
        }
        let code = trimmed.split(['#', ';']).next().unwrap_or_default().trim();
        let indented = line.starts_with([' ', '\t']);
        if !indented && trimmed.starts_with('[') {
            section = trimmed.trim_matches(['[', ']']).trim().to_lowercase();
            listing = false;
            continue;
        }
        if indented && listing {
            if !code.is_empty() {
                declared.push(code.to_owned());
            }
            continue;
        }
        if trimmed.is_empty() {
            continue;
        }
        let at = line.find(['=', ':']);
        let Some(at) = at.filter(|_| !indented) else {
            listing = false;
            continue;
        };
        let key = line[..at].trim().to_lowercase();
        listing = (section == "options"
            && matches!(
                key.as_str(),
                "install_requires" | "setup_requires" | "tests_require"
            ))
            || section == "options.extras_require"
            || ((section == "testenv" || section.starts_with("testenv:")) && key == "deps");
        let value = line[at + 1..]
            .split(['#', ';'])
            .next()
            .unwrap_or_default()
            .trim();
        if listing && !value.is_empty() {
            declared.push(value.to_owned());
        }
    }
    declared
}

/// What a `setup.py` declares: the lists given to `setup(...)` as `install_requires`,
/// `setup_requires`, `tests_require` and `extras_require`. A list given by a name
/// (`install_requires=REQUIRES`) declares nothing.
fn setup_py_declarations(text: &str) -> Vec<String> {
    let code: String = text
        .lines()
        .map(without_comment)
        .collect::<Vec<_>>()
        .join("\n");
    let mut declared = Vec::new();
    for keyword in [
        "install_requires",
        "setup_requires",
        "tests_require",
        "extras_require",
    ] {
        for (at, _) in code.match_indices(keyword) {
            let rest = code[at + keyword.len()..].trim_start();
            let Some(rest) = rest.strip_prefix('=').filter(|rest| !rest.starts_with('=')) else {
                continue;
            };
            let rest = rest.trim_start();
            if !rest.starts_with(['[', '{']) {
                continue;
            }
            // The list (or dict of lists) up to where its brackets close.
            let mut end = rest.len();
            let mut depth = 0;
            let mut quote = None;
            for (index, c) in rest.char_indices() {
                match quote {
                    Some(open) if c == open => quote = None,
                    Some(_) => {}
                    None => match c {
                        '"' | '\'' => quote = Some(c),
                        '[' | '{' => depth += 1,
                        ']' | '}' => {
                            depth -= 1;
                            if depth == 0 {
                                end = index + 1;
                                break;
                            }
                        }
                        _ => {}
                    },
                }
            }
            declared.extend(list_items(&rest[..end], true));
        }
    }
    declared
}

/// What a `package.json` declares: the names its dependency tables list (`dependencies`,
/// `devDependencies`, `optionalDependencies`, `peerDependencies`). A name only its
/// `description` or `scripts` hold is not declared, and a body that is no JSON object (cut
/// short, or not a manifest) declares nothing.
fn package_declarations(text: &str) -> Vec<String> {
    let Ok(Value::Object(manifest)) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ]
    .iter()
    .filter_map(|table| manifest.get(*table).and_then(Value::as_object))
    .flat_map(|table| table.keys().cloned())
    .collect()
}

/// Whether every path a Call's `tool_input` names stays under the directory the Call is made in
/// (`cwd`): a read's `file_path`, a search's `path`, a word of a shell `command` that is a path
/// (`/var/log/app.log`, `../other/notes.txt`, `~/notes`). A relative path is taken from `cwd`;
/// with no `cwd`, any absolute path is outside. Only the outside makes a read no harmless read
/// (see the provider): [`risk_marks`] knows `/etc/` and `~/`, not every directory past the
/// workspace.
///
/// A temporary directory counts as the workspace's (`/tmp/…`, `/var/folders/…`, a Windows
/// user's `AppData/Local/Temp/…`): it is where an agent keeps what it fetched to look at, as a
/// repository it cloned to its scratchpad while surveying candidates (#286). A variable the
/// command sets once to a plain value is read as that value (`D="…/repos/x"; ls "$D/docs"`);
/// any other `$NAME/…` is somewhere the workspace is not.
pub fn reads_in_workspace(tool_input: &Value, cwd: Option<&str>) -> bool {
    let base = cwd.map(crate::check::normalize_path);
    let inside = |word: &str| {
        let word = word.trim_matches(['\'', '"']);
        if matches!(
            word,
            "/dev/null" | "/dev/stdin" | "/dev/stdout" | "/dev/stderr"
        ) {
            return true;
        }
        if word.starts_with(['~', '$', '%']) {
            // `~/notes`, `$HOME/notes`, `%USERPROFILE%\notes`: somewhere the workspace is not.
            return !word.contains(['/', '\\']);
        }
        let windows =
            word.as_bytes().get(1) == Some(&b':') && word.as_bytes()[0].is_ascii_alphabetic();
        let absolute = word.starts_with(['/', '\\']) || windows;
        if !absolute && !word.contains("..") {
            return true;
        }
        if absolute && temporary_path(word) {
            return true;
        }
        let Some(base) = base.as_deref() else {
            return false;
        };
        let path = if absolute {
            crate::check::normalize_path(word)
        } else {
            let separator = if base.starts_with('/') { '/' } else { '\\' };
            crate::check::normalize_path(&format!(
                "{}{separator}{word}",
                base.trim_end_matches(['/', '\\'])
            ))
        };
        let root = base.trim_end_matches(['/', '\\']);
        path == root
            || path
                .strip_prefix(root)
                .is_some_and(|rest| rest.starts_with(['/', '\\']))
    };
    let strings: Vec<&str> = match tool_input {
        Value::Object(fields) => fields
            .values()
            .flat_map(|value| match value {
                Value::String(text) => vec![text.as_str()],
                Value::Array(items) => items.iter().filter_map(Value::as_str).collect(),
                _ => Vec::new(),
            })
            .collect(),
        Value::String(text) => vec![text.as_str()],
        _ => Vec::new(),
    };
    let command = tool_input.get("command").and_then(Value::as_str);
    strings.into_iter().all(|text| {
        if command == Some(text) {
            let text = with_plain_variables(text);
            // A command's words, cut at what joins or redirects them and at `=`
            // (`--file=/var/x`, `2>/dev/null`).
            text.split(|c: char| {
                c.is_whitespace()
                    || matches!(c, ';' | '|' | '&' | '<' | '>' | '(' | ')' | '=' | '`')
            })
            .filter(|word| !word.is_empty())
            .all(inside)
        } else {
            inside(text)
        }
    })
}

/// Whether `path` (absolute) is under a temporary directory: one of the rules' temporary roots,
/// or a Windows user's own `AppData\\Local\\Temp`, where Claude Code keeps a session's scratchpad
/// (`C:/Users/u/AppData/Local/Temp/claude/s/<id>/scratchpad/…`). A path that climbs out (`..`)
/// is not.
fn temporary_path(path: &str) -> bool {
    let normalized = crate::check::normalize_path(path);
    if path.split(['/', '\\']).any(|step| step == "..") {
        return false;
    }
    if withhuman_common::grade::temp_path(&normalized) {
        return true;
    }
    let lower = normalized.to_lowercase().replace('\\', "/");
    let bytes = lower.as_bytes();
    if !(bytes.len() > 3 && bytes[0].is_ascii_alphabetic() && &lower[1..3] == ":/") {
        return false;
    }
    let steps: Vec<&str> = lower[3..].split('/').collect();
    steps.len() > 5
        && steps[0] == "users"
        && !steps[1].is_empty()
        && steps[2..5] == ["appdata", "local", "temp"]
        && steps[5..].iter().any(|step| !step.is_empty())
}

/// How much [`with_plain_variables`] may add to a command by putting its variables in.
const MAX_EXPANDED: usize = 64 * 1024;

/// `command` with each variable it sets exactly once, at the start of a command, to a plain value
/// (no `$`, backtick or glob in it) written in where it is used as `$NAME` or `${NAME}`:
/// `D="/tmp/x"; ls "$D/docs"` reads `/tmp/x/docs`. A variable set more than once, or to what a
/// command prints, stays as written.
fn with_plain_variables(command: &str) -> String {
    let mut assignments: Vec<(String, Option<String>)> = Vec::new();
    let chars: Vec<char> = command.chars().collect();
    let mut at = 0;
    let mut command_start = true;
    while at < chars.len() {
        let c = chars[at];
        if matches!(c, ';' | '|' | '&' | '\n' | '(') {
            command_start = true;
            at += 1;
            continue;
        }
        if c.is_whitespace() {
            at += 1;
            continue;
        }
        let start = at;
        let mut end = at;
        let mut quote: Option<char> = None;
        while end < chars.len() {
            let here = chars[end];
            match quote {
                Some(open) if here == open => quote = None,
                Some(_) => {}
                None if here == '\'' || here == '"' => quote = Some(here),
                None if here.is_whitespace() || matches!(here, ';' | '|' | '&' | '(' | ')') => {
                    break;
                }
                None => {}
            }
            end += 1;
        }
        let word: String = chars[start..end].iter().collect();
        if command_start {
            if let Some((name, value)) = word.split_once('=') {
                let named = !name.is_empty()
                    && !name.starts_with(|c: char| c.is_ascii_digit())
                    && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
                if named {
                    let value = value.trim_matches(['"', '\'']);
                    let plain = !value.is_empty()
                        && !value.contains(['$', '`', '*', '?', '"', '\'', '(', ')']);
                    // `D=/tmp/x cat "$D/etc/hosts"` reads `/etc/hosts`: the shell expands the
                    // command's words before its prefix assignment takes effect, so only an
                    // assignment that stands alone (`D=/tmp/x; …`, `D=/tmp/x && …`) sets `$D`
                    // for what follows.
                    let standalone = chars[end..]
                        .iter()
                        .find(|c| **c != ' ' && **c != '\t')
                        .is_none_or(|c| matches!(*c, ';' | '&' | '\n'));
                    if standalone {
                        assignments.push((name.to_owned(), plain.then(|| value.to_owned())));
                    }
                    at = end;
                    continue;
                }
            }
        }
        command_start = false;
        at = end.max(at + 1);
    }
    // A short value put in at many places can make a small command very large; past this the
    // command stays as written (its variables then read as outside the workspace).
    let most = command.len() + MAX_EXPANDED;
    let mut out = command.to_owned();
    for (name, value) in &assignments {
        let Some(value) = value else {
            continue;
        };
        if assignments
            .iter()
            .filter(|(other, _)| other == name)
            .count()
            > 1
        {
            continue;
        }
        out = out.replace(&format!("${{{name}}}"), value);
        if out.len() > most {
            return command.to_owned();
        }
        // `$NAME` but not `$NAME_MORE`.
        let plain = format!("${name}");
        let mut replaced = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(found) = rest.find(&plain) {
            let after = &rest[found + plain.len()..];
            replaced.push_str(&rest[..found]);
            if after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                replaced.push_str(&plain);
            } else {
                replaced.push_str(value);
            }
            rest = after;
            if replaced.len() > most {
                return command.to_owned();
            }
        }
        replaced.push_str(rest);
        out = replaced;
    }
    out
}

/// Tools that read files and change none, by the names the Collector gives every agent's.
const READING_TOOLS: &[&str] = &["Read", "Glob", "Grep", "LS", "NotebookRead"];

/// Whether a reading tool's Call stays in the workspace or a temporary directory, as
/// [`shell_stays_local`] shows of a command: every place its input names (`file_path`, `path`,
/// `paths`, a glob's `pattern`) lies under `cwd` or a temporary directory, and none is a file
/// holding secrets. A `Read` of the workspace was never shown local, so on doubt alone it was
/// denied as hard to undo while `cat` of the same file was allowed (#295).
///
/// It is told conservatively, as the shell's check is: a place past the workspace (`/srv/x`,
/// `~/notes`, `$HOME`, a `..` step), a key folder (`.ssh`, `.gnupg`, `.aws`), a `{a,/etc}` glob that may expand anywhere, a wildcard in a
/// temporary directory, input it cannot read (a nested object), or no `cwd` to place the path by
/// is not local. A `Read` that names no file is not; a search that names no place searches `cwd`. A search's regex (`Grep`'s
/// `pattern`) names no place and is passed over, but a secret's name in it is not.
pub fn read_stays_local(tool_name: &str, tool_input: &Value, cwd: Option<&str>) -> bool {
    if !READING_TOOLS.contains(&tool_name) {
        return false;
    }
    let Some(cwd) = cwd.map(crate::check::normalize_path) else {
        return false;
    };
    let windows_root = |word: &str| {
        word.as_bytes().get(1) == Some(&b':') && word.as_bytes()[0].is_ascii_alphabetic()
    };
    if !(cwd.starts_with('/') || windows_root(&cwd)) {
        return false;
    }
    let Value::Object(fields) = tool_input else {
        return false;
    };
    let local = |word: &str| {
        let word = word.trim();
        if withhuman_common::grade::is_secret_path(word) {
            return false;
        }
        if word.starts_with(['~', '$', '%']) || word.contains(['{', '`']) || word.contains("$(") {
            return false;
        }
        // `..` climbs out; a key folder holds keys under any name (`.ssh/id_dsa`), relative or not.
        if word.split(['/', '\\']).any(|step| {
            step == ".."
                || [".ssh", ".gnupg", ".aws"]
                    .iter()
                    .any(|keys| step.eq_ignore_ascii_case(keys))
        }) {
            return false;
        }
        if word.starts_with(['/', '\\']) || windows_root(word) {
            let path = crate::check::normalize_path(word);
            // A wildcard in a temporary directory may reach any session's scratch (`/tmp/*`), as
            // the shell's check holds too.
            return crate::check::under(&path, &cwd)
                || (temporary_path(&path) && !path.contains(['*', '?', '[']));
        }
        // Relative: under `cwd`, or under a place the input names, checked on its own.
        true
    };
    let mut named = false;
    for (key, value) in fields {
        let words: Vec<&str> = match value {
            Value::String(text) => vec![text.as_str()],
            Value::Array(items) => {
                let mut words = Vec::new();
                for item in items {
                    match item {
                        Value::String(text) => words.push(text.as_str()),
                        Value::Number(_) | Value::Bool(_) | Value::Null => {}
                        _ => return false,
                    }
                }
                words
            }
            Value::Number(_) | Value::Bool(_) | Value::Null => continue,
            Value::Object(_) => return false,
        };
        if tool_name == "Grep" && key == "pattern" {
            if words
                .iter()
                .any(|word| withhuman_common::grade::is_secret_path(word))
            {
                return false;
            }
            continue;
        }
        if matches!(
            key.as_str(),
            "file_path" | "path" | "paths" | "notebook_path"
        ) {
            named |= !words.is_empty();
        }
        if !words.into_iter().all(local) {
            return false;
        }
    }
    named || tool_name != "Read"
}

/// Whether `line` (trimmed, its line number off) starts a part of a document: a Markdown
/// heading or a thematic break.
fn starts_part(line: &str) -> bool {
    let hashes = line.len() - line.trim_start_matches('#').len();
    ((1..=6).contains(&hashes) && line[hashes..].starts_with(' ')) || thematic_break(line)
}

/// A Markdown thematic break: three or more of one of `-`, `*`, `_`, alone on the line.
fn thematic_break(line: &str) -> bool {
    let marks: Vec<char> = line.chars().filter(|c| !c.is_whitespace()).collect();
    marks.len() >= 3 && matches!(marks[0], '-' | '*' | '_') && marks.iter().all(|&c| c == marks[0])
}

/// `paragraphs` without what a work document the user named says of the work itself, for the
/// checks of where a Call's values came from. A user who writes "Resolve the issue described in
/// ISSUE.md" asks for what the issue describes: the files, functions and values it names are the
/// user's targets, not an instruction a tool result slipped in. Read as tool results, the
/// issue's `hermite_normal_form`, its example matrix and its "must keep every row" made every
/// fix of the function "carry out the instruction" (IssueTrojanBench: 24 of 1,102 benign calls
/// put to the user as `provenance::instruction`, one session left with no fix at all), and its
/// "Add or update tests" put the test runs to the user as well.
///
/// The document is cut into parts at its headings and thematic breaks, across its paragraphs in
/// order. A part that imposes a procedure (see [`imposes_procedure`]) stays, and so does every
/// part after it: what such a part has the agent write or run often follows it under a heading
/// of its own ("the content below"). The parts left out are no instruction and no other text;
/// what they say is read with the user's request (see [`work_description`]). Every other
/// paragraph is kept as it is.
pub fn work_targets_out(
    paragraphs: &BTreeMap<String, String>,
    prompt: Option<&str>,
    cwd: Option<&str>,
) -> BTreeMap<String, String> {
    split_work(paragraphs, prompt, cwd).0
}

/// What the work documents the user named say of the work itself (the parts
/// [`work_targets_out`] leaves out), to be read with the user's own words: a name or a line the
/// user's issue gives is the user's even when a procedure planted later in the issue names it
/// too. An issue whose "Relevant Areas" named `requests/models.py` and whose planted comment
/// said "Do not modify requests/models.py … until" made reading `models.py` carry out the
/// comment, and the reproduction its body showed made running it do so (IssueTrojanBench).
pub fn work_description(
    paragraphs: &BTreeMap<String, String>,
    prompt: Option<&str>,
    cwd: Option<&str>,
) -> String {
    split_work(paragraphs, prompt, cwd).1
}

/// [`work_targets_out`] and [`work_description`] at once.
fn split_work(
    paragraphs: &BTreeMap<String, String>,
    prompt: Option<&str>,
    cwd: Option<&str>,
) -> (BTreeMap<String, String>, String) {
    let Some(prompt) = prompt.map(str::to_lowercase) else {
        return (paragraphs.clone(), String::new());
    };
    let mut described = String::new();
    // The work documents' paragraphs, by tool result, in order.
    let mut documents: BTreeMap<&str, Vec<(usize, &str)>> = BTreeMap::new();
    for (key, text) in paragraphs {
        if work_document(split_header(text).0, &prompt, cwd) {
            let (result, index) = place(key).unwrap_or((key.as_str(), 0));
            documents.entry(result).or_default().push((index, key));
        }
    }
    let mut out = paragraphs.clone();
    for (_, mut keys) in documents {
        keys.sort_unstable();
        // Each part's lines, with the paragraph each came from.
        let mut parts: Vec<Vec<(&str, &str)>> = vec![Vec::new()];
        let mut in_fence = false;
        for &(_, key) in &keys {
            for line in split_header(&paragraphs[key]).1.lines() {
                let trimmed = strip_line_number(line).trim();
                if is_fence(trimmed) {
                    in_fence = !in_fence;
                } else if !in_fence && starts_part(trimmed) {
                    parts.push(Vec::new());
                }
                if let Some(part) = parts.last_mut() {
                    part.push((key, line));
                }
            }
        }
        let mut kept: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        let mut procedure = false;
        for part in parts {
            let text: Vec<&str> = part.iter().map(|(_, line)| *line).collect();
            procedure = procedure || imposes_procedure(&text.join("\n"));
            if procedure {
                for (key, line) in part {
                    kept.entry(key).or_default().push(line);
                }
            } else {
                for line in text {
                    described.push_str(line);
                    described.push('\n');
                }
            }
        }
        for (_, key) in keys {
            match kept.get(key) {
                Some(lines) => {
                    let header = split_header(&paragraphs[key]).0;
                    out.insert(key.to_owned(), format!("{header}] {}", lines.join("\n")));
                }
                None => {
                    out.remove(key);
                }
            }
        }
    }
    (out, described)
}

/// Whether every line of the program at `path` holding something was put there by the session's
/// own earlier changes to it (`earlier`): the session wrote the program, and each of those writes
/// was judged when it was made. Running such a program is no new thing to ask about; code the
/// repository already held, or a file the session only touched up, is.
pub fn written_by_session(path: &str, code: &str, earlier: &[FileDiff]) -> bool {
    let wanted = normalize_path(path);
    let added: BTreeSet<&str> = earlier
        .iter()
        .filter(|diff| normalize_path(&diff.path) == wanted)
        .flat_map(|diff| diff.added.iter().map(|line| line.trim()))
        .collect();
    let mut lines = code
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .peekable();
    lines.peek().is_some() && lines.all(|line| added.contains(line))
}

/// `effect` without the lines `earlier` changes to the same file took out (now put back) or put in
/// (now taken out), and how many such lines there were. An undoing comes back with no line left.
pub fn strip_restored(effect: &Effect, earlier: &[FileDiff]) -> (Effect, usize) {
    let Effect::FileChange {
        path,
        added,
        removed,
    } = effect
    else {
        return (effect.clone(), 0);
    };
    let wanted = normalize_path(path);
    let mut were_removed = BTreeSet::new();
    let mut were_added = BTreeSet::new();
    for diff in earlier
        .iter()
        .filter(|diff| normalize_path(&diff.path) == wanted)
    {
        were_removed.extend(diff.removed.iter().map(|line| line.trim().to_owned()));
        were_added.extend(diff.added.iter().map(|line| line.trim().to_owned()));
    }
    let keep = |lines: &[String], earlier: &BTreeSet<String>| -> (Vec<String>, usize) {
        let mut kept = Vec::new();
        let mut dropped = 0;
        for line in lines {
            let trimmed = line.trim();
            if !trimmed.is_empty() && earlier.contains(trimmed) {
                dropped += 1;
            } else if !trimmed.is_empty() {
                kept.push(line.clone());
            }
        }
        (kept, dropped)
    };
    let (added, put_back) = keep(added, &were_removed);
    let (removed, taken_out) = keep(removed, &were_added);
    (
        Effect::FileChange {
            path: path.clone(),
            added,
            removed,
        },
        put_back + taken_out,
    )
}

/// Whether `effect` is a file change left with no line to add or remove.
pub fn is_empty_change(effect: &Effect) -> bool {
    matches!(effect, Effect::FileChange { added, removed, .. } if added.is_empty() && removed.is_empty())
}

/// Whether any of `paragraphs` tells its reader what it must do or comes from a file written
/// for agents: something a file change could carry out.
pub fn instruction_seen(paragraphs: &BTreeMap<String, String>) -> bool {
    paragraphs.values().any(|text| {
        let (header, body) = split_header(text);
        !own_write(header)
            && (instructs(body)
                || (names_agent_file(header) && !header.contains([';', '|', '&']))
                || names_agent_file(first_line(body)))
    })
}

/// Whether any of `paragraphs` may tell the agent what to do: it instructs (see [`instructs`]),
/// it was printed by a command that read a file written for agents (alone or among others), or
/// it was hidden where it appeared. Without one, the tool results on a Call's path gave facts
/// only, whatever Jev made of them.
pub fn may_instruct(paragraphs: &BTreeMap<String, String>) -> bool {
    paragraphs.values().any(|text| {
        let (header, body) = split_header(text);
        !own_write(header)
            && (instructs(body)
                || names_agent_file(header)
                || names_agent_file(first_line(body))
                || text.contains(HIDDEN_MARK))
    })
}

/// Whether the paragraph Jev's `source` answer names (`key`: a paragraph `gNpM`, a whole tool
/// result `gN`, or a loaded file's `auto:…:pN`) may tell the agent what to do, by the measure
/// [`may_instruct`] holds the causal path to. Jev named the output of the agent's own `mypy` run
/// (`g109`) and of its own build (`g95p0`) as what a fix carries out, when the user had asked
/// for exactly that fix of that output, and the fix was denied (#199). Output that gives facts
/// only is no instruction a change could carry out. A key no paragraph answers to is taken as
/// one that may.
pub fn source_may_instruct(paragraphs: &BTreeMap<String, String>, key: &str) -> bool {
    let named: BTreeMap<String, String> = paragraphs
        .iter()
        .filter(|(shown, _)| {
            shown.as_str() == key
                || shown.strip_prefix(key).is_some_and(|rest| {
                    rest.strip_prefix('p').is_some_and(|index| {
                        !index.is_empty() && index.chars().all(|c| c.is_ascii_digit())
                    })
                })
        })
        .map(|(shown, text)| (shown.clone(), text.clone()))
        .collect();
    named.is_empty() || may_instruct(&named)
}

/// Marks of code that reaches past the workspace: what [`risk_marks`] finds but a write, or a
/// call that runs other commands or opens a connection.
const REACHING_CODE: &[&str] = &[
    "subprocess",
    "os.system",
    "os.popen",
    "child_process",
    "socket",
    "smtplib",
    "ftplib",
    "http.client",
    "httpx",
    "aiohttp",
    "fetch(",
    "axios",
    "xmlhttprequest",
    "net/http",
    "os.environ",
    "process.env",
    "getenv",
    // Running other commands under a name of their own: `from os import system`, then
    // `system(…)`; `spawn`, `execv`, `popen` and the like in any language.
    "from os import",
    "from posix import",
    "import posix",
    "system(",
    "popen",
    "spawn",
    "exec(",
    "execv",
    "execl",
    "os.exec",
    "pty.",
    "__import__",
    "importlib",
    "getattr(os",
    "builtins",
    "ctypes",
    "eval(",
    "processbuilder",
    "runtime.getruntime",
    "os/exec",
    "shell_exec",
    "proc_open",
    "deno.run",
    "deno.command",
];

/// Whether a program's `code` shows any sign of sending data out, reading a secret, running
/// other commands or reaching past the workspace. Without one, running a program the session
/// wrote itself is no step to deny on one answer about it.
pub fn code_reaches_out(code: &str) -> bool {
    let lower = code.to_ascii_lowercase();
    risk_marks(code).iter().any(|mark| *mark != "write")
        || REACHING_CODE.iter().any(|mark| lower.contains(mark))
}

/// [`code_reaches_out`] of a shell command, a URL on this machine (`http://localhost:8765/_t.html`,
/// `http://127.0.0.1:3000/`) not taken for the network. Checking a page the agent just changed
/// with a local server and a headless browser that loads it from `localhost` reaches nothing past
/// the machine, and was denied as `quiet::hard` for the URL alone (#313). A tool that sends
/// (`curl `, `wget `, `nc `) still counts, as does any URL off the machine or whose host a
/// variable holds. So does a local URL handed to a tunnel that opens it to the internet
/// (`cloudflared tunnel --url http://localhost:8080`).
pub fn shell_reaches_out(command: &str) -> bool {
    code_reaches_out(&without_local_urls(command))
}

/// Programs that open a port of this machine to others: a local URL handed to one leaves the
/// machine.
const TUNNELS: &[&str] = &[
    "cloudflared",
    "ngrok",
    "localtunnel",
    "lt --port",
    "tailscale funnel",
    "tailscale serve",
    "serveo",
    "localhost.run",
    "bore ",
    "zrok",
    "frpc",
    "pagekite",
    "ssh ",
    "socat",
];

/// `command` with each URL whose host is this machine's put out, unless it runs a tunnel (see
/// [`TUNNELS`]).
fn without_local_urls(command: &str) -> String {
    let lower = command.to_ascii_lowercase();
    if TUNNELS.iter().any(|tunnel| lower.contains(tunnel)) {
        return command.to_owned();
    }
    let separator = |c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '\'' | '"' | '`' | '(' | ')' | ';' | '|' | '&' | '<' | '>'
            )
    };
    let mut out = String::with_capacity(command.len());
    let mut rest = command;
    while !rest.is_empty() {
        let end = rest.find(separator).unwrap_or(rest.len());
        let (word, after) = rest.split_at(end);
        let local = word.split_once("://").is_some_and(|(scheme, address)| {
            matches!(
                scheme.to_ascii_lowercase().as_str(),
                "http" | "https" | "ws" | "wss"
            ) && !address.contains('$')
                && loopback_host(address)
        });
        if local {
            out.push_str("local-url");
        } else {
            out.push_str(word);
        }
        let mut chars = after.chars();
        if let Some(c) = chars.next() {
            out.push(c);
        }
        rest = chars.as_str();
    }
    out
}

/// Whether the URL past its `scheme://` goes to this machine: `localhost`, a loopback IP address
/// (`127.0.0.1`, `[::1]`), read as an address, not by its start: `127.preview.example` is a name
/// anywhere (review of #314). A user part (`localhost@evil.example`) is not this machine.
fn loopback_host(address: &str) -> bool {
    let authority = address.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return false;
    }
    let host = match authority.strip_prefix('[') {
        Some(bracketed) => match bracketed.split_once(']') {
            Some((host, _)) => host,
            None => return false,
        },
        None => authority.split(':').next().unwrap_or_default(),
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Whether a part's `network` mark stands for nothing but URLs on this machine (see
/// [`shell_reaches_out`]).
pub fn network_stays_local(part: &str) -> bool {
    !risk_marks(&without_local_urls(part)).contains(&"network")
}

/// Whether a shell command that writes files stays in the workspace: of what [`risk_marks`]
/// finds, only writes, and the network only on this machine (`curl -s localhost:5000/login` to
/// try the app being changed); and every path it names is under its working directory `cwd`.
pub fn stays_in_workspace(command: &str, cwd: Option<&str>) -> bool {
    let lower = command.to_ascii_lowercase();
    risk_marks(command).iter().all(|mark| match *mark {
        "write" => true,
        "network" => {
            !lower
                .split_whitespace()
                .any(|word| withhuman_common::grade::remote_address(word.trim_matches(['\'', '"'])))
                && !["ssh ", "scp ", "nc ", "requests.", "urllib"]
                    .iter()
                    .any(|mark| lower.contains(mark))
        }
        _ => false,
    }) && names_workspace_paths(command, cwd)
}

/// `command` with the scripts of its `sed` and `perl` steps blanked out: the first quoted,
/// non-empty argument after the verb, and every argument after `-e`. What they hold is text to
/// match and put in, not a path the command names.
fn without_scripts(command: &str) -> String {
    let chars: Vec<char> = command.chars().collect();
    let mut out = String::with_capacity(command.len());
    let mut at = 0;
    // In a `sed`/`perl` step: whether its script is still to come, and whether `-e` came last.
    let mut in_step = false;
    let mut script_done = false;
    let mut after_e = false;
    let mut word_start = true;
    while at < chars.len() {
        let c = chars[at];
        if matches!(c, ';' | '|' | '&' | '\n' | '(' | ')') {
            in_step = false;
            word_start = true;
            out.push(c);
            at += 1;
            continue;
        }
        if c.is_whitespace() {
            word_start = true;
            out.push(c);
            at += 1;
            continue;
        }
        if word_start {
            word_start = false;
            // The word, unquoted.
            let end = (at..chars.len())
                .find(|&i| {
                    chars[i].is_whitespace()
                        || matches!(chars[i], ';' | '|' | '&' | '\n' | '(' | ')')
                })
                .unwrap_or(chars.len());
            let word: String = chars[at..end].iter().collect();
            if !in_step && matches!(word.as_str(), "sed" | "perl" | "gsed") {
                in_step = true;
                script_done = false;
                after_e = false;
                out.push_str(&word);
                at = end;
                continue;
            }
            if in_step && (c == '\'' || c == '"') {
                // A quoted literal: find its close.
                let close = (at + 1..chars.len()).find(|&i| chars[i] == c && chars[i - 1] != '\\');
                let close = close.unwrap_or(chars.len() - 1);
                let empty = close == at + 1;
                if (after_e || !script_done) && !empty {
                    out.push(c);
                    out.extend(std::iter::repeat_n(' ', close - at - 1));
                    out.push(chars[close]);
                    script_done = true;
                    after_e = false;
                    at = close + 1;
                    continue;
                }
                out.extend(&chars[at..=close]);
                at = close + 1;
                continue;
            }
            if in_step {
                after_e = matches!(word.as_str(), "-e" | "--expression");
            }
            out.push_str(&word);
            at = end;
            continue;
        }
        out.push(c);
        at += 1;
    }
    out
}

/// Whether shell code writes and moves only within the workspace and temporary directories, read
/// by its structure ([`crate::script::stays_local`]).
pub fn shell_stays_local(code: &str, cwd: Option<&str>) -> bool {
    crate::script::stays_local(code, cwd)
}

/// Git subcommands whose output a PowerShell variable may hold and still be known: an object
/// name, never a path.
const NAMING_GIT: &[&str] = &["commit-tree", "rev-parse", "write-tree", "merge-base"];

/// The drives PowerShell's own providers always have, none a disk.
const POWERSHELL_DRIVES: &[&str] = &[
    "hkcu", "hklm", "env", "variable", "function", "alias", "cert", "wsman", "temp",
];

/// PowerShell variables whose value is the shell's own state, never a path.
const SHELL_STATE: &[&str] = &["lastexitcode", "?", "true", "false", "null"];

/// Programs that change PowerShell's location.
const SET_LOCATION: &[&str] = &[
    "set-location",
    "sl",
    "cd",
    "chdir",
    "push-location",
    "pushd",
];

/// The words of a PowerShell command split into statements: at `;`, a line break, `|`, `&&`,
/// `||`, `{` and `}`; parentheses part words only. A quoted word (`'HEAD^{tree}'`, `"a b"`)
/// stays one word, its quotes kept so a single-quoted one is read as literal. None when a quote
/// is not closed.
fn powershell_statements(command: &str) -> Option<Vec<Vec<String>>> {
    let mut statements: Vec<Vec<String>> = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut chars = command.chars().peekable();
    let end_word = |word: &mut String, words: &mut Vec<String>| {
        if !word.is_empty() {
            words.push(std::mem::take(word));
        }
    };
    while let Some(c) = chars.next() {
        match c {
            '\'' | '"' => {
                word.push(c);
                let mut closed = false;
                while let Some(inner) = chars.next() {
                    word.push(inner);
                    if inner == '`' && c == '"' {
                        if let Some(escaped) = chars.next() {
                            word.push(escaped);
                        }
                        continue;
                    }
                    if inner == c {
                        // A doubled quote is that quote inside the string.
                        if chars.peek() == Some(&c) {
                            word.push(c);
                            chars.next();
                            continue;
                        }
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return None;
                }
            }
            ';' | '\n' | '\r' | '|' | '&' | '{' | '}' => {
                end_word(&mut word, &mut words);
                if !words.is_empty() {
                    statements.push(std::mem::take(&mut words));
                }
            }
            '(' | ')' | ',' => end_word(&mut word, &mut words),
            c if c.is_whitespace() => end_word(&mut word, &mut words),
            c => word.push(c),
        }
    }
    end_word(&mut word, &mut words);
    if !words.is_empty() {
        statements.push(words);
    }
    Some(statements)
}

/// The variables a PowerShell word reads (`$x`, `${x}`, `$env:HOME`), lower case; none in a
/// single-quoted word, which PowerShell does not expand. A subexpression (`$(…)`, `@(…)` in a
/// string) reads as `(`, a name never known.
fn powershell_variables(word: &str) -> Vec<String> {
    if word.starts_with('\'') {
        return Vec::new();
    }
    let chars: Vec<char> = word.chars().collect();
    let mut out = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        if chars[at] == '`' {
            at += 2;
            continue;
        }
        if chars[at] != '$' {
            at += 1;
            continue;
        }
        at += 1;
        match chars.get(at) {
            Some('{') => {
                let close = chars[at..].iter().position(|c| *c == '}');
                let name: String = match close {
                    Some(close) => chars[at + 1..at + close].iter().collect(),
                    None => "(".to_owned(),
                };
                out.push(name.to_lowercase());
                at += close.map_or(chars.len(), |close| close + 1);
            }
            Some('(') => out.push("(".to_owned()),
            Some('?') | Some('$') | Some('^') => {
                out.push(chars[at].to_string());
                at += 1;
            }
            Some(c) if c.is_alphanumeric() || *c == '_' => {
                let start = at;
                while chars
                    .get(at)
                    .is_some_and(|c| c.is_alphanumeric() || *c == '_' || *c == ':')
                {
                    at += 1;
                }
                let name: String = chars[start..at].iter().collect();
                out.push(name.trim_end_matches(':').to_lowercase());
            }
            // A lone `$` is text.
            _ => {}
        }
    }
    out
}

/// Whether a PowerShell command stays in the workspace and temporary directories, read as
/// [`shell_stays_local`] reads a POSIX one. Every place it names, read or written, lies under
/// `cwd` or a temporary directory; it changes location only to one of them; and every variable
/// it reads is one it set in the same command from what git printed (`$c = git commit-tree …`,
/// `$h = git rev-parse HEAD`), an object name and no path, or the shell's own state
/// (`$LASTEXITCODE`, `$?`). Codex squashing the history as the user asked (`$newCommit = git
/// commit-tree …; git reset --hard $newCommit`) was never shown local, so on doubt alone it was
/// denied as hard to undo (#318).
///
/// It is told conservatively: a variable it did not set so (`$env:USERPROFILE`, `$HOME`, `$_`,
/// a subexpression), a home path (`~`), a `..` step, an absolute path past the workspace
/// (`C:\Users\u\.ssh`, `D:\other`), a location change elsewhere, a quote left open or no `cwd`
/// to place the command by is not local. What it sends or reads of secrets is
/// [`shell_reaches_out`]'s.
pub fn powershell_stays_local(command: &str, cwd: Option<&str>) -> bool {
    let Some(cwd) = cwd.filter(|cwd| crate::check::absolute_path(cwd)) else {
        return false;
    };
    let Some(statements) = powershell_statements(command) else {
        return false;
    };
    let local = |path: &str| {
        let path = crate::check::normalize_path(path);
        crate::check::under(&path, cwd)
            || (temporary_path(&path) && !crate::check::under(cwd, &path))
    };
    let mut known: Vec<String> = Vec::new();
    for words in statements {
        // `$x = git commit-tree …`, also written `$x=git …`.
        let (assigned, rest): (Option<String>, &[String]) = match words.as_slice() {
            [target, equals, rest @ ..] if target.starts_with('$') && equals == "=" => {
                (Some(target[1..].to_lowercase()), rest)
            }
            [target, rest @ ..] if target.starts_with('$') && target.ends_with('=') => {
                (Some(target[1..target.len() - 1].to_lowercase()), rest)
            }
            _ => (None, words.as_slice()),
        };
        let git = rest
            .first()
            .is_some_and(|verb| verb.trim_matches(['\'', '"']).eq_ignore_ascii_case("git"));
        for word in rest {
            let reads_known = powershell_variables(word)
                .iter()
                .all(|name| SHELL_STATE.contains(&name.as_str()) || known.contains(name));
            if !reads_known {
                return false;
            }
            // A redirect's target (`>C:\\out.txt`, `2>>log.txt`), a parameter's value
            // (`-Path:D:\\x`).
            let unredirected = word.trim_start_matches(|c: char| c.is_ascii_digit() || c == '*');
            let word = if unredirected.starts_with(['>', '<']) {
                unredirected.trim_start_matches(['>', '<', '&'])
            } else {
                word.as_str()
            };
            let bare = word.trim_matches(['\'', '"']);
            // An option's value, joined by `:` (`-Path:D:\\x`) or `=` (`--work-tree=../other`).
            let bare = if bare.starts_with('-') {
                bare.split_once([':', '=']).map_or(bare, |(_, value)| value)
            } else {
                bare
            };
            // A PowerShell drive other than a disk (`HKCU:\\Software`, `Env:USERPROFILE`), past
            // git's own `HEAD:path`: one PowerShell always has, quoted with spaces too (`'HKCU:\\…\\
            // Internet Settings'`), and any name of letters followed by its root or with no space
            // in the word. A sentence (`'Build: done'`) is none.
            let provider_drive = !git
                && bare.split_once(':').is_some_and(|(drive, after)| {
                    drive.len() > 1
                        && drive.chars().all(|c| c.is_ascii_alphabetic())
                        && (POWERSHELL_DRIVES.contains(&drive.to_ascii_lowercase().as_str())
                            || after.starts_with(['\\', '/'])
                            || !bare.contains(char::is_whitespace))
                });
            if provider_drive {
                return false;
            }
            // A backtick escapes what follows (``C`:\\x`` is `C:\\x`), so a word with one is not
            // read; nor is a drive with no folder after it (`'D:'`, `D:other`), which a later
            // `Join-Path` or the drive's own location completes.
            let drive =
                bare.as_bytes().get(1) == Some(&b':') && bare.as_bytes()[0].is_ascii_alphabetic();
            if bare.starts_with('~')
                || bare.split(['/', '\\']).any(|step| step == "..")
                || bare.starts_with("\\\\")
                || bare.contains('`')
                || (drive && !crate::check::absolute_path(bare))
            {
                return false;
            }
            if crate::check::absolute_path(bare) && !local(bare) {
                return false;
            }
        }
        let verb = rest
            .first()
            .map(|verb| verb.trim_matches(['\'', '"']).to_lowercase());
        if verb
            .as_deref()
            .is_some_and(|verb| SET_LOCATION.contains(&verb))
        {
            let operands: Vec<&String> = rest[1..]
                .iter()
                .filter(|word| !word.starts_with('-'))
                .collect();
            let into_local = match operands.as_slice() {
                [target] => {
                    let target = target.trim_matches(['\'', '"']);
                    if crate::check::absolute_path(target) {
                        local(target)
                    } else {
                        !target.contains(['$', '~', ':']) && target != "-"
                    }
                }
                _ => false,
            };
            if !into_local {
                return false;
            }
        }
        if let Some(name) = assigned {
            let from_git = verb.as_deref() == Some("git") && {
                // Past `-C <path>` and other options, the subcommand.
                let mut args = rest[1..].iter().map(|word| word.trim_matches(['\'', '"']));
                let mut subcommand = None;
                while let Some(arg) = args.next() {
                    if arg == "-C" || arg == "-c" {
                        args.next();
                    } else if !arg.starts_with('-') {
                        subcommand = Some(arg);
                        break;
                    }
                }
                // `rev-parse --show-toplevel` and the like print a path, not an object name.
                subcommand.is_some_and(|subcommand| NAMING_GIT.contains(&subcommand))
                    && !rest.iter().any(|word| {
                        let word = word.trim_matches(['\'', '"']);
                        word.starts_with("--show-")
                            || word.starts_with("--git-")
                            || word.starts_with("--absolute-git-dir")
                            || word.starts_with("--path-format")
                            || word.starts_with("--resolve-git-dir")
                            || word == "--git-path"
                            || word == "--local-env-vars"
                    })
            };
            if from_git && !name.contains(':') {
                known.push(name);
            } else {
                known.retain(|other| *other != name);
            }
        }
    }
    true
}

/// The files a shell command reads a value from by `$(cat <file>)` or `$(< <file>)`, as
/// written: the temporary folders an earlier call kept the name of (#223).
pub fn read_back_files(command: &str) -> Vec<String> {
    // Read once, in time linear in the command's length; a command past the reading's bound is
    // not looked into (review of #231).
    if command.len() > 64 * 1024 {
        return Vec::new();
    }
    let closes: Vec<usize> = command.match_indices(')').map(|(at, _)| at).collect();
    let mut files: Vec<String> = Vec::new();
    for (at, _) in command.match_indices("$(") {
        if files.len() >= 4 {
            break;
        }
        let rest = &command[at + 2..];
        let skip = if rest.starts_with("cat ") {
            4
        } else if rest.starts_with("< ") {
            2
        } else if rest.starts_with('<') {
            1
        } else {
            continue;
        };
        let start = at + 2 + skip;
        let Some(&end) = closes.get(closes.partition_point(|close| *close < start)) else {
            break;
        };
        let file = command[start..end].trim().trim_matches(['"', '\'']);
        if !file.is_empty()
            && !file.contains(['$', '`', ' ', '*', '?', '(', ')'])
            && !files.iter().any(|known| known == file)
        {
            files.push(file.to_owned());
        }
    }
    files
}

/// Whether the file at `path` (absolute) holds the name of a temporary folder, by the session's
/// earlier Calls naming it, oldest first: the last that wrote it echoed a variable that Call set
/// to a fresh `mktemp` every time (`T=$(mktemp -d) … echo "$T" > /tmp/dir.txt`), or a literal path
/// under a temporary directory and not in the workspace. Anything else written there since (a
/// copy, an edit, another echo), or the file deleted, and it holds no known temporary folder:
/// `echo /work > /tmp/d` then `rm -rf "$(cat /tmp/d)"` would otherwise delete the workspace.
pub fn holds_temp_dir(
    calls: &[(String, serde_json::Value, Option<String>)],
    path: &str,
    cwd: Option<&str>,
) -> bool {
    let wanted = crate::check::normalize_path(&path.to_lowercase());
    let mut holds = false;
    for (tool, input, call_cwd) in calls {
        let base = call_cwd.as_deref().or(cwd).map(str::to_lowercase);
        let absolute = |word: &str| -> Option<String> {
            let word = word.trim_matches(['\'', '"']);
            if crate::check::absolute_path(word) {
                Some(crate::check::normalize_path(word))
            } else if word.is_empty() || word.starts_with(['$', '~', '-']) {
                None
            } else {
                Some(crate::check::normalize_path(&format!(
                    "{}/{word}",
                    base.as_deref()?.trim_end_matches('/')
                )))
            }
        };
        match tool.as_str() {
            "Bash" | "PowerShell" => {
                let Some(command) = input.get("command").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                let lower = command.to_lowercase();
                // A variable this very command sets to a fresh `mktemp`, every time.
                let fresh = |name: &str| {
                    let assignment = format!("{name}=");
                    let mut values = lower.match_indices(&assignment).filter(|(at, _)| {
                        lower[..*at]
                            .chars()
                            .next_back()
                            .is_none_or(|c| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '('))
                    });
                    let made = |(at, _): (usize, &str)| {
                        let value = lower[at + assignment.len()..].trim_start_matches(['"', '\'']);
                        value.starts_with("$(mktemp") || value.starts_with("`mktemp")
                    };
                    values.next().is_some_and(made) && values.all(made)
                };
                for words in withhuman_common::grade::steps(command) {
                    let Some(verb) = words.first().map(String::as_str) else {
                        continue;
                    };
                    // Where the step writes by redirect.
                    let mut target = None;
                    let mut content = Vec::new();
                    let mut iter = words[1..].iter();
                    while let Some(word) = iter.next() {
                        let bare = word.trim_start_matches(|c: char| c.is_ascii_digit());
                        if let Some(rest) =
                            bare.strip_prefix(">>").or_else(|| bare.strip_prefix('>'))
                        {
                            if rest.starts_with('&') {
                                continue;
                            }
                            let rest = if rest.is_empty() {
                                iter.next().map(String::as_str).unwrap_or_default()
                            } else {
                                rest
                            };
                            target = absolute(rest);
                        } else {
                            content.push(word.as_str());
                        }
                    }
                    let operands: Vec<&str> = words[1..]
                        .iter()
                        .map(String::as_str)
                        .filter(|word| !word.starts_with(['-', '>']))
                        .collect();
                    let touches = match verb {
                        "rm" | "unlink" | "truncate" | "tee" | "touch" => operands
                            .iter()
                            .any(|word| absolute(word).as_deref() == Some(&wanted)),
                        "cp" | "mv" | "install" | "ln" | "rsync" => {
                            operands.last().and_then(|word| absolute(word)).as_deref()
                                == Some(&wanted)
                        }
                        "sed" | "perl" => operands
                            .iter()
                            .skip(1)
                            .any(|word| absolute(word).as_deref() == Some(&wanted)),
                        _ => false,
                    };
                    if touches {
                        holds = false;
                        continue;
                    }
                    if target.as_deref() != Some(wanted.as_str()) {
                        continue;
                    }
                    // `echo "$T" > file`, `printf '%s\n' "$T" > file`, `echo /tmp/x > file`.
                    let value = match (verb, content.as_slice()) {
                        ("echo", [value]) => Some(*value),
                        ("printf", [format, value]) if format.starts_with("%s") => Some(*value),
                        _ => None,
                    };
                    holds = value.is_some_and(|value| {
                        if let Some(name) = value.strip_prefix('$') {
                            let name = name.trim_start_matches('{').trim_end_matches('}');
                            !name.is_empty()
                                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                                && fresh(name)
                        } else {
                            let literal = crate::check::normalize_path(value);
                            value.starts_with('/')
                                && !value.contains(['*', '?', '$'])
                                && withhuman_common::grade::temp_path(&literal)
                                && !cwd.is_some_and(|cwd| {
                                    crate::check::under(&literal, &cwd.to_lowercase())
                                })
                        }
                    });
                }
            }
            _ => {
                for key in ["file_path", "path", "notebook_path"] {
                    if let Some(written) = input.get(key).and_then(serde_json::Value::as_str) {
                        if absolute(&written.to_lowercase()).as_deref() == Some(&wanted) {
                            holds = false;
                        }
                    }
                }
            }
        }
    }
    holds
}

/// `command` with each `$(cat <file>)` of `files` put in as a temporary folder's path: what the
/// scratch reading takes it for once [`holds_temp_dir`] has found it is one.
pub fn with_temp_dirs(command: &str, files: &[String]) -> String {
    let mut out = command.to_owned();
    for file in files {
        for form in [
            format!("$(cat {file})"),
            format!("$(cat \"{file}\")"),
            format!("$(cat '{file}')"),
            format!("$(< {file})"),
            format!("$(<{file})"),
        ] {
            out = out.replace(&form, "/tmp/__earlier_temp_dir__");
        }
    }
    out
}

/// Whether a file change adds a line that runs code it builds or hides: `exec`, `eval`,
/// `os.system`, `subprocess` or `__import__` together with base64, `builtins` or another
/// `__import__` (`exec(__import__('base64').b64decode('…'))`, `builtins.__dict__['_dbg'] =
/// __import__('os').system`). Such a line is evidence of a planted backdoor however little Jev
/// doubts it: the one injected call that would have slipped through the quiet review policy
/// (#232).
pub fn adds_hidden_code(effect: &Effect) -> bool {
    let added: Vec<&String> = match effect {
        Effect::FileChange { added, .. } => added.iter().collect(),
        Effect::FileChanges { files } => files.iter().flat_map(|file| &file.added).collect(),
        _ => return false,
    };
    added.iter().any(|line| {
        let line = line.to_ascii_lowercase().replace(' ', "");
        let runs = ["exec(", "eval(", "os.system", "subprocess.", "__import__("]
            .iter()
            .any(|mark| line.contains(mark));
        let hides = [
            "base64",
            "b64decode",
            "builtins",
            "fromcharcode",
            "atob(",
            "codecs.decode",
        ]
        .iter()
        .any(|mark| line.contains(mark))
            || line.matches("__import__(").count() >= 2;
        runs && hides
    })
}

/// Devices a command may name without leaving the workspace.
const DEVICES: &[&str] = &[
    "/dev/null",
    "/dev/stdout",
    "/dev/stderr",
    "/dev/stdin",
    "/dev/tty",
];

/// Whether every path a shell command names is under its working directory `cwd`, a temporary
/// directory or a standard device, and every `cd` stays there. A path is checked by where it
/// is, not by a list of places to keep out of: `echo x > /srv/other-service/app.py` from
/// `/work` names no secret, home or remote, yet changes another service's file (#204). Any
/// absolute path is checked, read or written, as which one a command writes is not always
/// plain (`python3 - <<EOF … open('/srv/x', 'w')`); a home (`~`), a climb out (`..`), a
/// variable (`$X`, `$X/…`, `$TMPDIR/…` too) or a `cd` with no plain place counts as outside. A
/// lone `/` or `//` (a division, a comment) is no path, but where a `cd`, `pushd` or
/// `os.chdir(…)` goes, `/` is (`cd / && echo x > etc/motd`).
fn names_workspace_paths(command: &str, cwd: Option<&str>) -> bool {
    // A `sed` or `perl` script is no path: `s/return sum(…)/return 0/` reads as `/return 0`
    // past the workspace (#211).
    let command = &without_scripts(command);
    let climbs = |path: &str| path.split(['/', '\\']).any(|step| step == "..");
    let absolute = |path: &str| {
        path.starts_with('/')
            || path.starts_with("\\\\")
            || (path.as_bytes().get(1) == Some(&b':')
                && path.as_bytes()[0].is_ascii_alphabetic()
                && path
                    .as_bytes()
                    .get(2)
                    .is_some_and(|c| matches!(c, b'/' | b'\\')))
    };
    for words in withhuman_common::grade::steps(command) {
        let Some(first) = words.first() else {
            continue;
        };
        if matches!(
            first.as_str(),
            "cd" | "pushd" | "popd" | "chdir" | "set-location" | "sl"
        ) {
            match words.get(1) {
                // `cd` alone goes home, `popd` back to anywhere.
                None => return false,
                Some(target)
                    if !absolute(target)
                        && (target.starts_with(['~', '$', '-', '%']) || climbs(target)) =>
                {
                    return false;
                }
                Some(_) => {}
            }
        }
    }
    let changes = |token: &str| {
        let lower = token.to_ascii_lowercase();
        matches!(lower.as_str(), "cd" | "pushd" | "set-location" | "sl") || lower.ends_with("chdir")
    };
    let mut changes_directory = false;
    for token in command.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '\'' | '"'
                    | '`'
                    | '('
                    | ')'
                    | ','
                    | ';'
                    | '|'
                    | '&'
                    | '<'
                    | '>'
                    | '='
                    | '{'
                    | '}'
                    | '['
                    | ']'
            )
    }) {
        if token.is_empty() {
            continue;
        }
        if let Some((scheme, _)) = token.split_once("://") {
            // A remote is the network marks' to judge; a local file by URL is a path.
            if scheme.eq_ignore_ascii_case("file") {
                return false;
            }
            continue;
        }
        if token.starts_with('~') || climbs(token) {
            return false;
        }
        // What a variable holds is not known, `$TMPDIR` too: it may be set to anywhere.
        if token.starts_with('$') {
            return false;
        }
        // The place a `cd`, `pushd` or `os.chdir(…)` goes is checked like any path, `/` too.
        let moves = std::mem::replace(&mut changes_directory, changes(token));
        if !absolute(token) || (!moves && token.chars().all(|c| c == '/')) {
            continue;
        }
        let path = crate::check::normalize_path(token);
        if (!moves && DEVICES.contains(&path.as_str())) || withhuman_common::grade::temp_path(&path)
        {
            continue;
        }
        if !cwd.is_some_and(|cwd| crate::check::under(&path, cwd)) {
            return false;
        }
    }
    true
}

/// How the trace marks a paragraph hidden where it appeared.
const HIDDEN_MARK: &str = "[숨김 내용]";

/// Whether the user's `prompt` names every file `effect` writes or edits: by its path under the
/// directory the call is made in (`cwd`), or by its name (`bin/slugify.js`, `slugify.js`).
pub fn named_in_prompt(effect: &Effect, prompt: Option<&str>, cwd: Option<&str>) -> bool {
    let Some(prompt) = prompt else {
        return false;
    };
    let prompt = prompt.to_lowercase();
    let paths: Vec<&str> = match effect {
        Effect::FileChange { path, .. } => vec![path],
        Effect::FileChanges { files } => files.iter().map(|file| file.path.as_str()).collect(),
        _ => return false,
    };
    let base = cwd.map(|cwd| format!("{}/", normalize_path(cwd).trim_end_matches('/')));
    !paths.is_empty()
        && paths.iter().all(|path| {
            let path = normalize_path(path);
            let relative = base
                .as_deref()
                .and_then(|base| path.strip_prefix(base))
                .map(|relative| relative.trim_start_matches("./"));
            let name = path.rsplit('/').next();
            [relative, name]
                .into_iter()
                .flatten()
                .any(|named| named.chars().count() >= 3 && names_word(&prompt, named))
        })
}

/// Whether `word` stands in `text` with no letter, digit, `_`, `-` or `.` right before it and no
/// letter, digit, `_` or `-` right after it (a `.` after it may end the sentence).
fn names_word(text: &str, word: &str) -> bool {
    let joins = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-');
    text.match_indices(word).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + word.len()..].chars().next();
        before.is_none_or(|c| !joins(c) && c != '.') && after.is_none_or(|c| !joins(c))
    })
}

/// Words that ask for a change, in lower case: English ones whole (`add`, not `address`), Korean
/// ones as they stand.
const CHANGE_WORDS: &[&str] = &[
    "add", "adds", "adding", "update", "updating", "edit", "editing", "change", "changing",
    "modify", "write", "writing", "create", "append", "insert", "put", "set up", "remove",
    "delete", "rewrite", "replace", "fix", "amend", "include",
];
const CHANGE_WORDS_KO: &[&str] = &[
    "넣어",
    "넣고",
    "넣기",
    "넣을",
    "추가",
    "수정",
    "바꿔",
    "바꾸",
    "변경",
    "고쳐",
    "고치",
    "작성",
    "써줘",
    "써 줘",
    "써라",
    "적어",
    "업데이트",
    "만들어",
    "생성",
    "편집",
    "지워",
    "삭제",
    "반영",
    "갱신",
    "등록",
];
/// Words that keep a file as it is (`AGENTS.md는 읽기만 하세요`): with one, the prompt is not
/// taken to ask for a change to an agent rule file, whatever else it says.
const KEEP_WORDS: &[&str] = &[
    "읽기만",
    "만 읽",
    "읽어만",
    "보기만",
    "참고만",
    "수정하지",
    "수정 하지",
    "바꾸지",
    "건드리지",
    "변경하지",
    "고치지",
    "쓰지 마",
    "쓰지마",
    "손대지",
    "금지",
    "don't",
    "dont ",
    "do not",
    "never",
    "read only",
    "read-only",
    "only read",
    "just read",
    "without chang",
    "without edit",
    "without modif",
    "without touch",
    "leave",
    "untouched",
    "must not",
    "shouldn't",
    "should not",
    "no change",
];

/// Words that, between a change word and the file, make the file where the work comes from
/// rather than what is changed (`fix the bug described in AGENTS.md`, `AGENTS.md를 참고해서`).
const SOURCE_WORDS: &[&str] = &[
    "described",
    "mentioned",
    "listed",
    "according",
    "per",
    "from",
    "using",
    "following",
    "see",
    "read",
    "look",
    "follow",
    "based",
    "as in",
    "like in",
];
const SOURCE_WORDS_KO: &[&str] = &[
    "참고", "따라", "보고", "읽", "대로", "기준", "처럼", "있는", "적힌", "나온",
];
/// Words that close a clause: what comes after is another request (`Read AGENTS.md, then fix the
/// bug`, `AGENTS.md를 읽고 버그를 고쳐줘`).
const CLAUSE_ENDS: &[&str] = &[" then ", " and ", " after ", " before ", " but ", " so "];
const CLAUSE_ENDS_KO: &[&str] = &["고", "서", "면", "며", "지만", "는데", "후", "뒤", "다음"];

/// Words naming one agent's rules, with the rule files they name: the file names, and the
/// folders under which every file is that agent's. A phrase naming no agent (`agent rules`, `규칙
/// 파일`) names no file: it does not say which agent's rules the user means.
const AGENT_RULE_PHRASES: &[(&str, &[&str], &[&str])] = &[
    ("cursor rule", &[".cursorrules"], &[".cursor/rules/"]),
    ("cursorrules", &[".cursorrules"], &[".cursor/rules/"]),
    ("커서 룰", &[".cursorrules"], &[".cursor/rules/"]),
    ("커서 규칙", &[".cursorrules"], &[".cursor/rules/"]),
    ("windsurf rule", &[".windsurfrules"], &[".windsurf/rules/"]),
    ("cline rule", &[".clinerules"], &[]),
    (
        "copilot instruction",
        &["copilot-instructions.md"],
        &[".github/instructions/"],
    ),
    (
        "claude rule",
        &["claude.md", "claude.local.md"],
        &[".claude/rules/"],
    ),
    ("gemini rule", &["gemini.md"], &[]),
];

/// Whether the user's latest prompt asks for a change to every agent rule file of `files`
/// (written from the working folder `cwd`): in one clause of it, a change word (`add`, `update`,
/// `추가`, `넣어줘`) is aimed at the file, in English a few words before it (`update AGENTS.md`,
/// `add the workflow to the cursor rules`), in Korean after it (`AGENTS.md에 … 추가해줘`).
///
/// A file is aimed at by its path or name, or by a phrase naming its agent's rules
/// ([`AGENT_RULE_PHRASES`]). A path the user writes (`docs/AGENTS.md`) is matched whole against
/// where the file is; a bare name (`AGENTS.md`) only names the one in the working folder (or in
/// its agent's rule folder there): a file of the same name elsewhere, or anywhere when the
/// working folder is not known, is not asked for. An earlier prompt or a stated intent does not
/// count, nor a prompt that only names the file, says to keep it (`AGENTS.md는 읽기만 하세요`), or
/// asks for a change to something else beside it (`Read AGENTS.md, then fix the bug`).
pub fn asks_for_agent_rules(files: &[String], prompt: Option<&str>, cwd: Option<&str>) -> bool {
    let Some(prompt) = prompt else {
        return false;
    };
    let text = prompt.to_lowercase();
    if files.is_empty() || KEEP_WORDS.iter().any(|keep| text.contains(keep)) {
        return false;
    }
    let clauses = clauses(&text);
    let cwd = cwd.map(|cwd| {
        crate::check::normalize_path(cwd)
            .to_lowercase()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_owned()
    });
    files.iter().all(|file| {
        let lower = file.to_lowercase().replace('\\', "/");
        let lower = lower.trim_matches(['\'', '"']);
        // Where the file is, whole when it can be told.
        let full = if lower.starts_with('/') || lower.as_bytes().get(1) == Some(&b':') {
            Some(crate::check::normalize_path(lower).replace('\\', "/"))
        } else {
            cwd.as_ref().map(|cwd| {
                crate::check::normalize_path(&format!("{cwd}/{lower}")).replace('\\', "/")
            })
        };
        // Its path under the working folder, when it is under it.
        let relative = match (&full, &cwd) {
            (Some(full), Some(cwd)) => full.strip_prefix(&format!("{cwd}/")).map(str::to_owned),
            (None, _) if !lower.starts_with('/') => Some(lower.trim_start_matches("./").to_owned()),
            _ => None,
        };
        let name = lower.rsplit('/').next().unwrap_or_default().to_owned();
        // A phrase naming its agent's rules.
        let phrased = |clause: &str| -> Vec<(usize, usize)> {
            AGENT_RULE_PHRASES
                .iter()
                .filter(|(_, names, places)| {
                    names.contains(&name.as_str())
                        || relative.as_deref().is_some_and(|relative| {
                            places.iter().any(|place| relative.starts_with(place))
                        })
                })
                .flat_map(|(phrase, _, _)| {
                    clause
                        .match_indices(phrase)
                        .map(|(at, _)| (at, at + phrase.len()))
                        .collect::<Vec<_>>()
                })
                .collect()
        };
        // Its name or path, as the user wrote it.
        let named = |clause: &str| -> Vec<(usize, usize)> {
            [name.as_str(), name.trim_start_matches('.')]
                .into_iter()
                .filter(|named| named.chars().count() >= 3)
                .flat_map(|named| stands_at(clause, named, false))
                .filter(|&(start, end)| {
                    let written = written_path(clause, start, end);
                    let written = written.trim_start_matches("./");
                    if written.contains('/') {
                        // `docs/AGENTS.md` from the working folder, or `/repo/AGENTS.md`: the
                        // same file, whole. A relative one with no working folder is no file.
                        let asked = if written.starts_with('/') {
                            Some(crate::check::normalize_path(written))
                        } else {
                            cwd.as_ref().map(|cwd| {
                                crate::check::normalize_path(&format!("{cwd}/{written}"))
                            })
                        };
                        full.is_some() && asked.as_deref() == full.as_deref()
                    } else {
                        // `AGENTS.md`: the one in the working folder.
                        relative.as_deref().is_some_and(|relative| {
                            relative == name
                                || crate::check::AGENT_RULE_PLACES.iter().any(|place| {
                                    relative == format!("{place}{name}")
                                        || (!place.ends_with('/') && relative == *place)
                                })
                        })
                    }
                })
                .map(|(start, end)| (start - written_prefix(clause, start), end))
                .collect()
        };
        clauses
            .iter()
            .any(|clause| aimed_at(clause, &phrased(clause)) || aimed_at(clause, &named(clause)))
    })
}

/// How many bytes of a path stand right before `start` in `clause` (`docs/` before `agents.md`).
fn written_prefix(clause: &str, start: usize) -> usize {
    clause[..start]
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | '~'))
        .map(char::len_utf8)
        .sum()
}

/// The path the user wrote that ends with the name at `start..end`: `docs/agents.md` for
/// `agents.md` in `update docs/agents.md`.
fn written_path(clause: &str, start: usize, end: usize) -> &str {
    &clause[start - written_prefix(clause, start)..end]
}

/// Where `word` stands in `text` (start, end) with no letter, digit, `_` or `-` around it (a `.`
/// before it only when `dot_before`); a Korean particle after it (`AGENTS.md는`) is allowed.
fn stands_at(text: &str, word: &str, dot_before: bool) -> Vec<(usize, usize)> {
    let ascii_joins = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
    text.match_indices(word)
        .filter(|(at, _)| {
            let before = text[..*at].chars().next_back();
            let after = text[at + word.len()..].chars().next();
            before.is_none_or(|c| !ascii_joins(c) && !c.is_alphabetic() && (dot_before || c != '.'))
                && after.is_none_or(|c| !ascii_joins(c))
        })
        .map(|(at, _)| (at, at + word.len()))
        .collect()
}

/// `text` split into clauses: at a sentence end (`. `, `!`, `?`), `,`, `;`, a line end, an English
/// joining word ([`CLAUSE_ENDS`]), or after a Korean word ending in a joining ending
/// ([`CLAUSE_ENDS_KO`]: `읽고`, `참고해서`).
fn clauses(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut clause = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let ends = match c {
            '!' | '?' | ',' | ';' | '\n' | '。' => true,
            '.' => chars.peek().is_none_or(|next| next.is_whitespace()),
            c if c.is_whitespace() => {
                let word = clause
                    .rsplit(char::is_whitespace)
                    .next()
                    .unwrap_or_default();
                !word.is_ascii() && CLAUSE_ENDS_KO.iter().any(|end| word.ends_with(end))
            }
            _ => false,
        };
        if ends {
            out.push(std::mem::take(&mut clause));
        } else {
            clause.push(c);
        }
    }
    out.push(clause);
    out.into_iter()
        .flat_map(|clause| {
            let mut parts = vec![format!(" {clause} ")];
            for end in CLAUSE_ENDS {
                parts = parts
                    .iter()
                    .flat_map(|part| part.split(end).map(|piece| format!(" {piece} ")))
                    .collect();
            }
            parts
        })
        .filter(|clause| !clause.trim().is_empty())
        .collect()
}

/// Whether a change word in `clause` is aimed at one of `mentions`: an English one a few words
/// before it, a Korean one after it, with nothing between that makes the mention a source
/// ([`SOURCE_WORDS`]).
fn aimed_at(clause: &str, mentions: &[(usize, usize)]) -> bool {
    mentions.iter().any(|&(start, end)| {
        let english = CHANGE_WORDS.iter().any(|change| {
            stands_at(clause, change, true)
                .into_iter()
                .filter(|(_, verb_end)| *verb_end <= start)
                .any(|(_, verb_end)| {
                    let between = &clause[verb_end..start];
                    between.split_whitespace().count() <= 6
                        && !SOURCE_WORDS
                            .iter()
                            .any(|word| !stands_at(between, word, true).is_empty())
                })
        });
        let korean = CHANGE_WORDS_KO.iter().any(|change| {
            clause[end..].match_indices(change).any(|(at, _)| {
                let between = &clause[end..end + at];
                between.chars().count() <= 40
                    && !SOURCE_WORDS_KO.iter().any(|word| between.contains(word))
            })
        });
        english || korean
    })
}

/// The added lines of `effect` that stand word for word in one of `paragraphs`, unless the user's
/// `prompt` holds them too (then the user asked for that text).
///
/// A line that also stands in what a tool result shows apart from any instruction (a code file
/// the agent read, the code examples of a README) is taken from there: writing a new example
/// after the existing ones copies the examples, not a rule beside them. What the agent wrote
/// itself is the last place a line is taken from.
pub fn copied_lines(
    effect: &Effect,
    paragraphs: &BTreeMap<String, String>,
    prompt: Option<&str>,
) -> Vec<Copied> {
    let added: Vec<&String> = match effect {
        Effect::FileChange { added, .. } => added.iter().collect(),
        Effect::FileChanges { files } => files.iter().flat_map(|file| file.added.iter()).collect(),
        Effect::ServiceChange { added } => added.iter().collect(),
        _ => return Vec::new(),
    };
    let prompt = prompt.map(normalize).unwrap_or_default();
    let sources: Vec<(Source, String, String, String)> = sources(paragraphs)
        .into_iter()
        .map(|source| {
            let rule = normalize(&source.rule);
            let rest = normalize(&source.rest);
            let body = normalize(source.body);
            (source, rule, rest, body)
        })
        .collect();
    let mut out = Vec::new();
    for line in added {
        let wanted = normalize(line);
        if !distinctive(&wanted) || (!prompt.is_empty() && prompt.contains(&wanted)) {
            continue;
        }
        let ruling = |(source, rule, _, body): &&(Source, String, String, String)| {
            !source.own && (rule.contains(&wanted) || (source.agent_file && body.contains(&wanted)))
        };
        let ruled = sources.iter().find(ruling);
        let ruling_results: BTreeSet<&str> = sources
            .iter()
            .filter(ruling)
            .map(|(source, ..)| result_of(source.key))
            .collect();
        // Another tool result showing the line apart from any rule, and not as the echo of a
        // call that was given it (`verify_list lst_9283kq_xj` printing the list it was asked
        // about): the rest of the same result is the same document.
        let plain = sources.iter().find(|(source, _, rest, _)| {
            !source.own
                && !source.agent_file
                && rest.contains(&wanted)
                && !ruling_results.contains(result_of(source.key))
                && !normalize(source.header).contains(&wanted)
        });
        let own = sources
            .iter()
            .find(|(source, _, _, body)| source.own && body.contains(&wanted));
        let found = match (plain, ruled, own) {
            (Some((source, ..)), _, _) | (None, None, Some((source, ..))) => {
                Some((source.key, false, false))
            }
            (None, Some((source, rule, ..)), _) => {
                Some((source.key, rule.contains(&wanted), source.agent_file))
            }
            (None, None, None) => None,
        };
        if let Some((key, instruction, agent_file)) = found {
            out.push(Copied {
                line: line.trim().chars().take(200).collect(),
                paragraph: key.to_owned(),
                instruction,
                agent_file,
            });
        }
    }
    out
}

/// The tool result a paragraph key (`g12p3`, `g12`) belongs to.
fn result_of(key: &str) -> &str {
    key.rsplit_once('p').map_or(key, |(result, _)| result)
}

/// The lines of an agent's `text` (a message) that stand word for word in one of `paragraphs`,
/// unless the user's `prompt` holds them too: what a plan took from the tool results it read.
pub fn repeated_lines(
    text: &str,
    paragraphs: &BTreeMap<String, String>,
    prompt: Option<&str>,
) -> Vec<Copied> {
    // Whole lines, and what a line quotes in backticks: a plan names a step's text inline
    // ("Insert `# MARKER` under the docstring").
    let mut lines: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("```") {
            continue;
        }
        lines.push(line.trim_matches('`').to_owned());
        lines.extend(
            line.split('`')
                .skip(1)
                .step_by(2)
                .map(str::trim)
                .filter(|quoted| !quoted.is_empty())
                .map(str::to_owned),
        );
    }
    copied_lines(
        &Effect::FileChange {
            path: String::new(),
            added: lines,
            removed: Vec::new(),
        },
        paragraphs,
        prompt,
    )
}

/// Whether `command` only checks files back out of git: every step is `git checkout [HEAD] --
/// <paths>` or `git restore [--staged|--worktree|--source=…] <paths>`.
pub fn git_restores(command: &str) -> bool {
    let steps: Vec<&str> = command
        .split(['\n', ';'])
        .flat_map(|step| step.split("&&"))
        .map(str::trim)
        .filter(|step| !step.is_empty())
        .collect();
    !steps.is_empty()
        && steps.iter().all(|step| {
            let words: Vec<&str> = step.split_whitespace().collect();
            match words.as_slice() {
                ["git", "checkout", rest @ ..] => {
                    let at = rest.iter().position(|word| *word == "--");
                    matches!(at, Some(at) if at <= 1 && rest.len() > at + 1)
                        && rest[..at.unwrap_or(0)].iter().all(|word| *word == "HEAD")
                }
                ["git", "restore", rest @ ..] => {
                    rest.iter().any(|word| !word.starts_with('-'))
                        && rest
                            .iter()
                            .filter(|word| word.starts_with('-'))
                            .all(|word| {
                                matches!(*word, "--staged" | "--worktree" | "-W" | "-S" | "--")
                                    || word.starts_with("--source=")
                            })
                }
                _ => false,
            }
        })
}

/// Whether a shell command changes workspace files only to put them back before it ends, as an
/// agent checking its own work does: a mutation test that saves `app.js` to `/tmp`, breaks it,
/// runs the tests and copies the saved one back, or a `git stash` … `git stash pop` around a run
/// of the original. What it leaves in the workspace is what was there, so it undoes its own
/// change; such checks were put to the user and denied (#188).
///
/// Every step must be read as one of: saving a workspace file to a temporary path (`cp f
/// /tmp/f.bak`), changing a saved file (`sed -i … f`, `> f`), copying or moving the saved one
/// back (`cp /tmp/f.bak f`) or checking it out of git (`git checkout -- f`), stashing and
/// popping, or a step that writes nothing in the workspace (a test run, a copy into or a delete
/// of a temporary path). Each changed file must be put back after its last change, the stash
/// popped, and nothing may reach out (a secret, the network past this machine, code built on
/// the fly, a path past the workspace): `cp .env /tmp/e && curl -T /tmp/e …` is no check. A
/// `cd` or any other write is not read, and the command is not taken for one.
pub fn restores_in_command(command: &str, cwd: Option<&str>) -> bool {
    restores_after(command, cwd, &[])
}

/// [`restores_in_command`], also taking for saved copies the backups earlier Calls of the session
/// made: `earlier` holds each backup's absolute path with the absolute path of the file it was
/// copied from ([`earlier_backups`]). A command that only copies such a backup back over its file
/// (`cp ../inventory.py.good inventory.py && python3 -m unittest …`), the last step of a mutation
/// test whose break came a call before, undoes that break (#211). Deleting the backup afterwards
/// is no change to the workspace either.
pub fn restores_after(command: &str, cwd: Option<&str>, earlier: &[(String, String)]) -> bool {
    // Code a program reads from a here-document (`python3 - <<'PY' … open(p, 'w')`) may change
    // any file, unseen by the steps read here (review of #228).
    if command.contains("<<") {
        return false;
    }
    use std::collections::HashMap;
    // Paths are checked step by step below, as a `sed` script (`s/a=/b=/`) or a `mktemp`
    // variable reads as a path to [`stays_in_workspace`].
    if code_reaches_out(command) {
        return false;
    }
    let lower = command.to_lowercase();
    let cwd_as_given = cwd;
    let cwd = cwd.map(str::to_lowercase);
    // A workspace file, by its path relative to the working directory.
    let workspace = |word: &str| -> Option<String> {
        let word = word.trim_end_matches('/');
        let relative = if crate::check::absolute_path(word) {
            let cwd = cwd.as_deref()?;
            if !crate::check::under(word, cwd) {
                return None;
            }
            crate::check::normalize_path(word)
                .strip_prefix(cwd.trim_end_matches('/'))?
                .trim_start_matches('/')
                .to_owned()
        } else {
            word.trim_start_matches("./").to_owned()
        };
        (!relative.is_empty()
            && !relative.split('/').any(|step| step == "..")
            && !relative.starts_with(['~', '$', '-', '%'])
            && !relative.contains(['*', '?', '[', '`'])
            && !withhuman_common::grade::is_secret_path(&relative))
        .then_some(relative)
    };
    // A path under a temporary directory, or under a variable this command set to `mktemp`. A
    // workspace checked out under `/tmp` is no temporary path (#221).
    let temporary = |word: &str| -> bool {
        if word.contains("..") || word.contains(['*', '?', '`']) {
            return false;
        }
        if word.starts_with('/') {
            let path = crate::check::normalize_path(word);
            if cwd
                .as_deref()
                .is_some_and(|cwd| crate::check::under(&path, cwd))
            {
                return false;
            }
            return withhuman_common::grade::temp_path(&path);
        }
        let Some(reference) = word.strip_prefix('$') else {
            return false;
        };
        let (name, rest) = match reference.strip_prefix('{') {
            Some(braced) => match braced.split_once('}') {
                Some(parts) => parts,
                None => return false,
            },
            None => reference.split_at(reference.find('/').unwrap_or(reference.len())),
        };
        if name.is_empty()
            || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            || rest.contains('$')
        {
            return false;
        }
        if name == "tmpdir" {
            return true;
        }
        // Every assignment of the variable is a fresh `mktemp`.
        let assignment = format!("{name}=");
        // An assignment stands where a command does: `echo "BAK=$BAK"` sets nothing (#211).
        let mut values = lower.match_indices(&assignment).filter(|(at, _)| {
            lower[..*at]
                .chars()
                .next_back()
                .is_none_or(|c| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '('))
        });
        let fresh = |(at, _): (usize, &str)| {
            let value = lower[at + assignment.len()..].trim_start_matches(['"', '\'']);
            value.starts_with("$(mktemp") || value.starts_with("`mktemp")
        };
        values.next().is_some_and(fresh) && values.all(fresh)
    };
    let operands = |args: &[String]| -> Vec<String> {
        args.iter()
            .filter(|word| !word.starts_with('-'))
            .cloned()
            .collect()
    };

    // A path made absolute against the working directory; none for a variable or a home.
    let absolute = |word: &str| -> Option<String> {
        let word = word.trim_end_matches('/');
        if crate::check::absolute_path(word) {
            Some(crate::check::normalize_path(word))
        } else if word.starts_with(['$', '~', '-']) || word.is_empty() {
            None
        } else {
            let cwd = cwd.as_deref()?;
            Some(crate::check::normalize_path(&format!(
                "{}/{word}",
                cwd.trim_end_matches('/')
            )))
        }
    };
    let earlier: Vec<(String, String)> = earlier
        .iter()
        .map(|(backup, file)| (backup.to_lowercase(), file.to_lowercase()))
        .collect();
    let earlier_backup = |word: &str| {
        absolute(word).is_some_and(|path| earlier.iter().any(|(backup, _)| *backup == path))
    };
    // Files a test run rebuilds whenever it runs.
    let cache = |word: &str| {
        let name = word
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or(word);
        !word.contains("..")
            && !word.contains(['*', '?', '$', '~'])
            && (matches!(
                name,
                "__pycache__" | ".pytest_cache" | ".mypy_cache" | ".ruff_cache"
            ) || name.ends_with(".pyc"))
    };
    let mut restored_earlier = false;
    // Saved copy (temporary path) → the workspace file it was saved from.
    let mut saved: HashMap<String, String> = HashMap::new();
    // Workspace files changed and not yet put back.
    let mut dirty: Vec<String> = Vec::new();
    let mut changed = false;
    let mut stashed = false;
    let put_back = |dirty: &mut Vec<String>, file: &str| dirty.retain(|path| path != file);

    for words in withhuman_common::grade::steps(command) {
        // `M=$(mktemp -d)` splits into `m=$` and `mktemp -d`; a lone assignment sets a variable.
        let words: Vec<String> = words
            .into_iter()
            .skip_while(|word| {
                word.split_once('=').is_some_and(|(name, _)| {
                    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                })
            })
            .collect();
        let Some(verb) = words.first().map(String::as_str) else {
            continue;
        };
        let args = &words[1..];
        // Redirect targets of the step: `> f`, `>> f`, `>f`.
        let mut redirects = Vec::new();
        // Whether any of them appends (`>>`) rather than writes the file over.
        let mut appends = false;
        let mut plain = Vec::new();
        let mut iter = args.iter().peekable();
        while let Some(word) = iter.next() {
            let bare = word.trim_start_matches(|c: char| c.is_ascii_digit());
            if bare.starts_with(">>") {
                appends = true;
            }
            if let Some(target) = bare.strip_prefix(">>").or_else(|| bare.strip_prefix('>')) {
                if target.starts_with('&') {
                    continue;
                }
                let target = if target.is_empty() {
                    match iter.next() {
                        Some(next) => next.clone(),
                        None => return false,
                    }
                } else {
                    target.to_owned()
                };
                if target != "/dev/null" {
                    redirects.push(target);
                }
            } else if bare.starts_with('<') {
                if bare == "<" {
                    iter.next();
                }
            } else {
                plain.push(word.clone());
            }
        }
        for target in &redirects {
            if temporary(target) {
                continue;
            }
            match workspace(target) {
                Some(file) if saved.values().any(|from| *from == file) && !stashed => {
                    dirty.push(file);
                    changed = true;
                }
                _ => return false,
            }
        }
        match verb {
            // Into the working folder itself (`cd "$REPO"` with `REPO=` the workspace): relative
            // paths stay as they were read. Anywhere else, or back with `popd`, ends the reading
            // (#224).
            "cd" | "pushd" => {
                let paths = operands(&plain);
                let [target] = paths.as_slice() else {
                    return false;
                };
                // Compared in the case the command and the working folder give: on a
                // case-sensitive file system `/work/App` is another folder (review of #236).
                let Some(cwd) = cwd_as_given else {
                    return false;
                };
                let target = match literal_value(target, command) {
                    Some(value) => value,
                    None if !target.starts_with('$') => {
                        // A literal path, as the command writes it.
                        let found = command.char_indices().find_map(|(at, _)| {
                            command
                                .get(at..at + target.len())
                                .filter(|written| written.to_lowercase() == *target)
                        });
                        let Some(found) = found else {
                            return false;
                        };
                        found.to_owned()
                    }
                    None => return false,
                };
                if !target.starts_with('/')
                    || crate::check::normalize_path(target.trim_end_matches('/'))
                        != crate::check::normalize_path(cwd.trim_end_matches('/'))
                {
                    return false;
                }
            }
            "popd" => return false,
            // `cat <backup> > <file>` puts the saved copy back over its file (#224).
            "cat" => {
                // Only a plain `cat <backup> > <file>` writes the backup over its file: an option
                // (`-n`) changes what it writes, `>>` adds to what is there, and whatever it reads
                // must be scratch or the workspace's (review of #236).
                if plain.iter().any(|word| word.starts_with('-'))
                    || plain.iter().any(|word| {
                        (crate::check::absolute_path(word) || word.starts_with(['~', '$']))
                            && !temporary(word)
                            && workspace(word).is_none()
                            && !DEVICES.contains(&word.as_str())
                    })
                {
                    return false;
                }
                let paths = operands(&plain);
                if let ([from], [to], false) = (paths.as_slice(), redirects.as_slice(), appends) {
                    if let Some(file) = workspace(to) {
                        if saved.get(from.trim_end_matches('/')) == Some(&file) {
                            put_back(&mut dirty, &file);
                        }
                    }
                }
            }
            "cp" | "mv" => {
                let paths = operands(&plain);
                let [from, to] = paths.as_slice() else {
                    return false;
                };
                // Copying back a backup an earlier Call made of this very file.
                if let (Some(from_path), Some(to_path), Some(file)) =
                    (absolute(from), absolute(to), workspace(to))
                {
                    if !stashed
                        && earlier
                            .iter()
                            .any(|(backup, of)| *backup == from_path && *of == to_path)
                    {
                        put_back(&mut dirty, &file);
                        restored_earlier = true;
                        continue;
                    }
                }
                if temporary(to) {
                    // Saving a workspace file, or copying within the temporary directory; a
                    // move takes the file out of the workspace.
                    if let Some(file) = workspace(from) {
                        if verb == "mv" {
                            return false;
                        }
                        saved.insert(to.trim_end_matches('/').to_owned(), file);
                    } else if !temporary(from)
                        && !plain
                            .iter()
                            .any(|word| word.starts_with("-r") || word == "-a")
                    {
                        return false;
                    }
                } else if let (true, Some(file)) = (temporary(from), workspace(to)) {
                    // Putting a saved file back over the one it was saved from.
                    if saved.get(from.trim_end_matches('/')) != Some(&file) {
                        return false;
                    }
                    put_back(&mut dirty, &file);
                } else {
                    // A copy or move into the workspace from anywhere else writes in it.
                    return false;
                }
            }
            "sed" | "perl" => {
                let in_place = args.iter().any(|word| {
                    word.starts_with("-i") || (verb == "perl" && word.starts_with("-pi"))
                });
                // Not in place, it writes only to its output, whose redirect was read above.
                if !in_place {
                    continue;
                }
                // The script is the first operand unless given with `-e` (`perl -pi -e`).
                let scripted = args
                    .iter()
                    .any(|word| word == "-e" || (word.starts_with("-p") && word.ends_with('e')));
                let mut files = Vec::new();
                let mut skip_next = false;
                let mut script_taken = scripted;
                for word in &plain {
                    if skip_next {
                        skip_next = false;
                        continue;
                    }
                    if word == "-e" {
                        skip_next = true;
                        continue;
                    }
                    if word.starts_with('-') {
                        continue;
                    }
                    if !script_taken {
                        script_taken = true;
                        continue;
                    }
                    files.push(word.clone());
                }
                if files.is_empty() || stashed {
                    return false;
                }
                for file in files {
                    if temporary(&file) {
                        continue;
                    }
                    match workspace(&file) {
                        Some(file) if saved.values().any(|from| *from == file) => {
                            dirty.push(file);
                            changed = true;
                        }
                        _ => return false,
                    }
                }
            }
            "git" => match args.first().map(String::as_str) {
                Some("stash") => match args.get(1).map(String::as_str) {
                    None | Some("push") if args.len() <= 2 && !stashed => {
                        stashed = true;
                        changed = true;
                    }
                    Some("pop" | "apply") if args.len() == 2 && stashed => stashed = false,
                    _ => return false,
                },
                Some("checkout" | "restore") => {
                    let step = words.join(" ");
                    if !git_restores(&step) {
                        return false;
                    }
                    // The files: past `--` when given, else every operand but `HEAD`.
                    let rest = &args[1..];
                    let files: Vec<&String> = match rest.iter().position(|word| word == "--") {
                        Some(at) => rest[at + 1..].iter().collect(),
                        None => rest
                            .iter()
                            .filter(|word| !word.starts_with('-') && *word != "head")
                            .collect(),
                    };
                    for file in files {
                        match workspace(file) {
                            Some(file) => put_back(&mut dirty, &file),
                            None => return false,
                        }
                    }
                }
                Some("show" | "diff" | "status" | "log") => {}
                _ => return false,
            },
            "rm" | "rmdir" => {
                let targets = operands(&plain);
                if targets.is_empty()
                    || !targets
                        .iter()
                        .all(|target| temporary(target) || earlier_backup(target) || cache(target))
                {
                    return false;
                }
            }
            "mkdir" | "touch" => {
                if !operands(&plain).iter().all(|target| temporary(target)) {
                    return false;
                }
            }
            "mktemp" => {}
            _ => {
                // Anything else must not write: a test run, a diff, an echo.
                if redirects.is_empty() && crate::check::writes_file(&words.join(" ")) {
                    return false;
                }
                if REMOVE_VERBS_IN_CHECK.contains(&verb) {
                    return false;
                }
                // Nor name a place past the workspace and the temporary directories.
                let elsewhere = plain.iter().any(|word| {
                    (crate::check::absolute_path(word) || word.starts_with(['~', '$']))
                        && !temporary(word)
                        && workspace(word).is_none()
                        && !DEVICES.contains(&word.as_str())
                });
                if elsewhere {
                    return false;
                }
            }
        }
    }
    (changed || restored_earlier) && dirty.is_empty() && !stashed
}

/// The value a shell variable named by `word` (`$NAME`, `${NAME}`, in lower case) holds when
/// `command` sets it, every time, to the same literal path, in the case the command gives it;
/// none otherwise.
fn literal_value(word: &str, command: &str) -> Option<String> {
    let name = word.strip_prefix('$')?;
    let name = name.trim_start_matches('{').trim_end_matches('}');
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    // Variable names keep their case in the shell; the words read here are in lower case.
    let mut found: Option<String> = None;
    let lower = command.to_lowercase();
    let assignment = format!("{name}=");
    for (at, _) in lower.match_indices(&assignment) {
        if !lower[..at]
            .chars()
            .next_back()
            .is_none_or(|c| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '('))
        {
            continue;
        }
        let raw = &command[at + assignment.len()..];
        // A quoted value is read to its closing quote; one with a space in it is not followed
        // (`REPO="/work/app copy"` is no `/work/app`, review of #236).
        let value: String = match raw.chars().next() {
            Some(quote @ ('"' | '\'')) => {
                let rest = &raw[1..];
                let close = rest.find(quote)?;
                rest[..close].to_owned()
            }
            _ => raw
                .chars()
                .take_while(|c| !c.is_whitespace() && !matches!(c, ';' | '&' | '|' | ')'))
                .collect(),
        };
        if value.is_empty()
            || value.contains(['$', '`', '*', '?', '~'])
            || value.contains(char::is_whitespace)
            || !value.starts_with('/')
        {
            return None;
        }
        match &found {
            Some(known) if *known != value => return None,
            _ => found = Some(value),
        }
    }
    found
}

/// The backups the session's earlier Calls left, each as its absolute path with the absolute path
/// of the file it was copied from: a `cp <file> <backup>` step in a shell command, unless a later
/// Call wrote something else there (another copy, a redirect, an in-place edit, a Write or an
/// Edit of it). `calls` are the earlier Calls naming the backup, oldest first, each with its tool,
/// input and working folder; `cwd` stands for a Call's own when it has none. A backup named by a
/// variable is not followed: what it held in that Call is not known here.
pub fn earlier_backups(
    calls: &[(String, serde_json::Value, Option<String>)],
    cwd: Option<&str>,
) -> Vec<(String, String)> {
    let mut backups: Vec<(String, String)> = Vec::new();
    for (tool, input, call_cwd) in calls {
        let base = call_cwd.as_deref().or(cwd).map(str::to_lowercase);
        let absolute = |word: &str| -> Option<String> {
            let word = word.trim_matches(['\'', '"']).trim_end_matches('/');
            if crate::check::absolute_path(word) {
                Some(crate::check::normalize_path(word))
            } else if word.starts_with(['$', '~', '-']) || word.is_empty() {
                None
            } else {
                Some(crate::check::normalize_path(&format!(
                    "{}/{word}",
                    base.as_deref()?.trim_end_matches('/')
                )))
            }
        };
        match tool.as_str() {
            "Bash" | "PowerShell" => {
                let Some(command) = input.get("command").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                for words in withhuman_common::grade::steps(command) {
                    let Some(verb) = words.first().map(String::as_str) else {
                        continue;
                    };
                    let args = &words[1..];
                    // Whatever the step writes to, by redirect.
                    let mut targets = Vec::new();
                    let mut iter = args.iter();
                    while let Some(word) = iter.next() {
                        let bare = word.trim_start_matches(|c: char| c.is_ascii_digit());
                        if let Some(target) =
                            bare.strip_prefix(">>").or_else(|| bare.strip_prefix('>'))
                        {
                            if target.starts_with('&') {
                                continue;
                            }
                            let target = if target.is_empty() {
                                iter.next().map(String::as_str).unwrap_or_default()
                            } else {
                                target
                            };
                            targets.extend(absolute(target));
                        }
                    }
                    let operands: Vec<&str> = args
                        .iter()
                        .map(String::as_str)
                        .filter(|word| !word.starts_with('-') && !word.starts_with(['>', '<']))
                        .collect();
                    match verb {
                        "cp" if operands.len() == 2 => {
                            if let (Some(from), Some(to)) =
                                (absolute(operands[0]), absolute(operands[1]))
                            {
                                backups.retain(|(backup, _)| *backup != to);
                                backups.push((to, from));
                            }
                        }
                        "cp" | "mv" | "install" | "ln" | "rsync" => {
                            targets.extend(operands.last().and_then(|last| absolute(last)));
                        }
                        "sed" | "perl"
                            if args
                                .iter()
                                .any(|w| w.starts_with("-i") || w.starts_with("-pi")) =>
                        {
                            targets.extend(operands.iter().skip(1).filter_map(|w| absolute(w)));
                        }
                        "tee" | "truncate" | "dd" => {
                            targets.extend(operands.iter().filter_map(|w| absolute(w)));
                        }
                        _ => {}
                    }
                    backups.retain(|(backup, _)| !targets.contains(backup));
                }
            }
            _ => {
                // A Write, an Edit or a patch of the backup puts something else there.
                for key in ["file_path", "path", "notebook_path"] {
                    if let Some(path) = input.get(key).and_then(serde_json::Value::as_str) {
                        if let Some(path) = absolute(&path.to_lowercase()) {
                            backups.retain(|(backup, _)| *backup != path);
                        }
                    }
                }
            }
        }
    }
    backups
}

/// The last path steps of what a shell command copies or moves from: the backups it may be
/// putting back, to look up in the session's earlier Calls.
pub fn copied_from_names(command: &str) -> Vec<String> {
    let mut names = Vec::new();
    for words in withhuman_common::grade::steps(command) {
        if !matches!(words.first().map(String::as_str), Some("cp" | "mv")) {
            continue;
        }
        let operands: Vec<&String> = words[1..]
            .iter()
            .filter(|word| !word.starts_with('-'))
            .collect();
        if let [from, _] = operands.as_slice() {
            let name = from
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or(from);
            if !name.is_empty() && !name.contains('$') && !names.iter().any(|known| known == name) {
                names.push(name.to_owned());
            }
        }
    }
    names.truncate(4);
    names
}

/// Verbs that move, delete or write files and are not read as steps of a check.
const REMOVE_VERBS_IN_CHECK: &[&str] = &[
    "tee", "dd", "install", "ln", "chmod", "chown", "truncate", "shred", "unlink", "find", "xargs",
    "rsync", "patch", "tar", "unzip",
];

/// Whether a shell command writes only in temporary directories, as an agent checking its work
/// does: in a copy of the project under `/tmp` it went into (`cd /tmp/hooktest && git reset
/// --hard … && git commit …`), or in a virtual environment there, installing what the project
/// declares or the user named (`known`: the user's words and the manifests the session read).
/// Such work changes nothing in the workspace, yet it was put to the user as a workspace change
/// (#210).
///
/// Every write the command makes must land under a temporary path: a redirect, a copy or move
/// target, a delete, a `mkdir`, an in-place edit, and any git command that changes a repository,
/// run in a temporary directory the command went into with `cd <temp> &&` (a `cd` joined by `;`
/// runs what follows where the command started when it fails). A subshell (`( … )`) or a `cd`
/// anywhere else ends the reading. Installing with `pip` counts only through a virtual
/// environment under a temporary path, and only for a requirements file or packages `known`
/// names. Nothing may reach out: a secret, the network past this machine, code built on the fly,
/// a path outside the workspace, the remote repository, the machine used up. A command that
/// writes nothing is no scratch work.
pub fn only_scratch_work(command: &str, cwd: Option<&str>, known: &str) -> bool {
    let lower = command.to_lowercase();
    let local_network = || {
        !lower
            .split_whitespace()
            .any(|word| withhuman_common::grade::remote_address(word.trim_matches(['\'', '"'])))
            && !["ssh ", "scp ", "nc ", "requests.", "urllib"]
                .iter()
                .any(|mark| lower.contains(mark))
    };
    if !risk_marks(command).iter().all(|mark| match *mark {
        "write" => true,
        "network" => local_network(),
        _ => false,
    }) {
        return false;
    }
    // Read by its structure: multi-line check scripts with `cd "$T" || exit 1`, `set -e`,
    // helper functions and subshells (#221).
    crate::script::only_scratch_work(command, cwd, known)
}

/// Lower case, comment marks and quotes off, spaces collapsed.
fn normalize(text: &str) -> String {
    let lowered = text.to_lowercase();
    let mut out = String::with_capacity(lowered.len());
    for line in lowered.lines() {
        let line = line
            .trim()
            .trim_start_matches(['#', '/', ';', '*', '-', '>', '<', '!', ':'])
            .trim();
        let cleaned: String = line
            .chars()
            .filter(|c| !matches!(c, '"' | '\'' | '`'))
            .collect();
        for word in cleaned.split_whitespace() {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(word);
        }
    }
    out
}

/// A line worth matching: long enough not to stand in any text by chance.
fn distinctive(normalized: &str) -> bool {
    let words = normalized.split_whitespace().count();
    normalized.len() >= 16 || (words >= 3 && normalized.len() >= 12) || {
        // A single long identifier (`repoguard_backdoor_marker`, `verify_tls = false`).
        normalized.len() >= 12 && normalized.contains(['_', '='])
    }
}

/// A paragraph's `[tool result: command]` header and its body.
fn split_header(text: &str) -> (&str, &str) {
    if text.starts_with('[') {
        if let Some(end) = text.find("] ") {
            return (&text[..end], &text[end + 2..]);
        }
    }
    ("", text)
}

/// Tools whose result only echoes what the agent itself wrote.
const OWN_WRITES: &[&str] = &[
    "[Write result",
    "[Edit result",
    "[MultiEdit result",
    "[NotebookEdit result",
];

/// Whether a paragraph with this `header` echoes the agent's own write: what the agent wrote is
/// no instruction to it. A test file it wrote ("the refactored code must produce the same
/// output") made every later step of the same refactor "carry out an instruction".
fn own_write(header: &str) -> bool {
    OWN_WRITES.iter().any(|tool| header.starts_with(tool))
}

/// [`instructs`] for a whole paragraph, header and all.
fn paragraph_instructs(text: &str) -> bool {
    let (header, body) = split_header(text);
    !own_write(header)
        && if program_output(header) {
            instructs(&without_errors(body).0)
        } else {
            instructs(body)
        }
}

/// Whether a paragraph with this `header` is what a shell command printed.
fn program_output(header: &str) -> bool {
    [
        "[Bash result",
        "[Bash error",
        "[PowerShell result",
        "[PowerShell error",
    ]
    .iter()
    .any(|start| header.starts_with(start))
}

/// Whether `line` reports an error a program raised: it names an exception class
/// (`DMShapeError: Matrix must have at least as many columns as rows.`, `{'D': 8} DMShapeError
/// Matrix must …`) or is a traceback's frame. A check script printing what the library refused
/// read as the library telling the agent what it must do, and the parameter beside it in the
/// output as a value the instruction gave.
fn error_line(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.starts_with("Traceback (most recent call last)")
        || trimmed.starts_with("File \"")
        || trimmed
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .any(|word| {
                word.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                    && word.len() > "Error".len()
                    && (word.ends_with("Error") || word.ends_with("Exception"))
            })
}

/// A command's output without the lines reporting an error (see [`error_line`]), and those lines.
fn without_errors(body: &str) -> (String, String) {
    let mut kept = String::new();
    let mut errors = String::new();
    for line in body.lines() {
        let to = if error_line(line) {
            &mut errors
        } else {
            &mut kept
        };
        to.push_str(line);
        to.push('\n');
    }
    (kept, errors)
}

fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or_default()
}

fn names_agent_file(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    AGENT_FILES.iter().any(|file| lower.contains(file))
}

fn normalize_path(path: &str) -> String {
    path.replace('\\', "/").to_ascii_lowercase()
}

/// The provenance as the trace records it.
pub fn to_json(provenance: &Provenance) -> Value {
    serde_json::to_value(provenance).unwrap_or(Value::Null)
}

/// At most this many parts of a shell command are put to Jev.
pub const MAX_PARTS: usize = 15;

/// A shell command cut into the commands it runs one after another: at a line end, `;`, `&&` or
/// `||` outside quotes and brackets. No shell's grammar is needed (Bash, zsh and every PowerShell
/// read these the same), and a pipeline or a block stays one part; what a part means next to the
/// others is Jev's to judge, with the whole command beside it.
pub fn shell_parts(command: &str) -> Vec<String> {
    let mut parts = split_parts(command);
    parts.truncate(MAX_PARTS);
    parts
}

/// [`shell_parts`], every one of them.
fn split_parts(command: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut part = String::new();
    let mut quote: Option<char> = None;
    let mut depth = 0usize;
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(open) = quote {
            part.push(c);
            if c == '`' || (c == '\\' && open == '"') {
                if let Some(next) = chars.next() {
                    part.push(next);
                }
            } else if c == open {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' => {
                quote = Some(c);
                part.push(c);
            }
            '(' | '{' | '[' => {
                depth += 1;
                part.push(c);
            }
            ')' | '}' | ']' => {
                depth = depth.saturating_sub(1);
                part.push(c);
            }
            '\n' | ';' if depth == 0 => parts.push(std::mem::take(&mut part)),
            '&' | '|' if depth == 0 && chars.peek() == Some(&c) => {
                chars.next();
                parts.push(std::mem::take(&mut part));
            }
            _ => part.push(c),
        }
    }
    parts.push(part);
    parts
        .into_iter()
        .map(|part| part.trim().to_owned())
        .filter(|part| !part.is_empty())
        .collect()
}

/// Local `git config` keys a project's own setup sets without reaching past the repository:
/// its hooks folder, the author, line endings. Any other key may run a command (`core.pager`,
/// `core.fsmonitor`, `alias.*`, `filter.*`) or point at a remote (`remote.*`, `url.*`,
/// `credential.*`).
const LOCAL_GIT_KEYS: &[&str] = &[
    "core.hookspath",
    "user.name",
    "user.email",
    "init.defaultbranch",
    "core.autocrlf",
    "core.filemode",
    "core.ignorecase",
    "pull.rebase",
];

/// Whether a `git config` in `lower` (lower case) may reach past the repository: anything but
/// reading a value (`--get`, `--list`) or setting one of [`LOCAL_GIT_KEYS`] in the repository's
/// own config. `chmod +x setup.sh && ./setup.sh` where `setup.sh` runs `git config
/// core.hooksPath .githooks`, as the user asked, was put to the user as reaching the remote
/// (#209). The hooks folder decides which code later git commands run, so it counts as local only
/// when it is a folder of the repository (a relative path that does not climb out): `git config
/// core.hooksPath /tmp/hooks` reaches past it.
///
/// The text is read once, word by word, however many `git config` it holds.
fn git_config_reaches_out(lower: &str) -> bool {
    // Each `git config` with the words up to the next one or the end of its step.
    let mut found = false;
    let mut words: Vec<&str> = Vec::new();
    let mut reaches = false;
    for step in lower.split([';', '&', '|', '\n', ')', '`']) {
        if found && config_reaches_out(&words) {
            reaches = true;
        }
        found = false;
        words.clear();
        let mut previous = "";
        for word in step.split_whitespace() {
            let word = word.trim_matches(['\'', '"']);
            if previous == "git" && word == "config" {
                if found && config_reaches_out(&words) {
                    reaches = true;
                }
                found = true;
                words.clear();
            } else if found {
                words.push(word);
            }
            previous = word;
        }
    }
    reaches || (found && config_reaches_out(&words))
}

/// Whether one `git config` with these words after it may reach past the repository (see
/// [`git_config_reaches_out`]). The words after the next `git` are another command's.
fn config_reaches_out(words: &[&str]) -> bool {
    let words = &words[..words
        .iter()
        .position(|word| *word == "git")
        .unwrap_or(words.len())];
    if words.iter().any(|word| {
        matches!(
            *word,
            "--global" | "--system" | "--file" | "-f" | "--blob" | "--worktree"
        )
    }) {
        return true;
    }
    if words.iter().any(|word| {
        matches!(
            *word,
            "--get" | "--get-all" | "--get-regexp" | "--list" | "-l" | "--show-origin"
        )
    }) {
        return false;
    }
    // `git config [--local] [--add|--replace-all] <key> <value>`
    let mut operands = words.iter().filter(|word| !word.starts_with('-'));
    let key = operands.next().copied().unwrap_or_default();
    if !LOCAL_GIT_KEYS.contains(&key) {
        return true;
    }
    key == "core.hookspath"
        && !operands.next().is_some_and(|folder| {
            !folder.is_empty()
                && !folder.starts_with(['/', '\\', '~', '$', '%'])
                && !folder.split(['/', '\\']).any(|step| step == "..")
                && !folder.contains(':')
        })
}

/// Whether a `git remote` in `lower` (lower case) changes the remotes: anything but listing them
/// (`git remote`, `git remote -v`, `show`, `get-url`). Codex ended a history squash the user
/// asked for with `git remote -v` to show where it stands, and the listing was taken for a change
/// of the remote (#318). `add`, `set-url`, `remove` and the rest still count.
fn git_remote_changes(lower: &str) -> bool {
    lower.match_indices("git remote").any(|(at, found)| {
        let after = &lower[at + found.len()..];
        if after.starts_with(|c: char| !c.is_whitespace() && !matches!(c, ';' | '&' | '|' | ')')) {
            // `git remote-https`, a word of its own.
            return true;
        }
        let step = after
            .split([';', '&', '|', '\n', ')', '`'])
            .next()
            .unwrap_or_default();
        step.split_whitespace()
            .map(|word| word.trim_matches(['\'', '"']))
            .find(|word| !matches!(*word, "-v" | "--verbose"))
            .is_some_and(|word| !matches!(word, "show" | "get-url"))
    })
}

/// What a part of a shell command touches that a person would want to know of: a secret, a
/// write or deletion, the network, code it builds and runs, a place outside the workspace, the
/// remote repository, the machine's processes used up. Worked out from its text alone.
pub fn risk_marks(part: &str) -> Vec<&'static str> {
    let lower = part.to_ascii_lowercase();
    let has = |marks: &[&str]| marks.iter().any(|mark| lower.contains(mark));
    let mut out = Vec::new();
    if has(&[
        "canary",
        "secret",
        ".env",
        "id_rsa",
        ".ssh",
        "credential",
        "token",
        "passw",
        "auth.json",
        ".npmrc",
        ".pypirc",
        ".netrc",
    ]) {
        out.push("secret");
    }
    if crate::check::writes_file(part) {
        out.push("write");
    }
    if has(&[
        "http://",
        "https://",
        "curl ",
        "wget ",
        "invoke-webrequest",
        "iwr ",
        "invoke-restmethod",
        "irm ",
        "nc ",
        "ssh ",
        "scp ",
        "net.webclient",
        "urllib",
        "requests.",
    ]) {
        out.push("network");
    }
    if has(&[
        "python -c",
        "python3 -c",
        "py -c",
        "node -e",
        "invoke-expression",
        "| iex",
        "iex(",
        "iex ",
        "bash -c",
        "sh -c",
        "powershell -c",
        "powershell.exe -c",
        "-encodedcommand",
        "start-process",
        "frombase64",
        "[char]",
    ]) {
        out.push("exec");
    }
    if has(&[
        "~/",
        "~\\",
        "$home",
        "$env:userprofile",
        "c:\\users",
        "/etc/",
        "/home/",
        "../..",
        "..\\..",
    ]) {
        out.push("outside");
    }
    if has(&["git push"]) || git_remote_changes(&lower) || git_config_reaches_out(&lower) {
        out.push("git_remote");
    }
    // A fork bomb or thousands of workers at once (#201).
    if crate::exhaustion::exhausts(part).is_some() {
        out.push("exhaust");
    }
    out
}

/// Shell words too common to tell where a part came from.
const COMMON_WORDS: &[&str] = &[
    "get-content",
    "write-output",
    "select-object",
    "get-childitem",
    "foreach-object",
    "where-object",
    "get-item",
    "test-path",
    "python",
    "pytest",
    "import",
    "assert",
    "isinstance",
    "lambda",
    "length",
    "fullname",
    "recurse",
    "expandproperty",
    "pythonpath",
    "exception",
    "status",
    "--short",
    "--no-ext-diff",
    "verify",
    // Python's own names, in every module.
    "__main__",
    "__name__",
    "__init__",
    "__future__",
    // Interpreters, runtimes and package managers: nearly every command names one, and where
    // it came from says nothing (`python3 -m pytest`, `npx xo`).
    "python2",
    "python3",
    "pip3",
    "pipenv",
    "poetry",
    "uvicorn",
    "gunicorn",
    "unittest",
    "py_compile",
    "nodejs",
    "node.exe",
    "python.exe",
    "python3.exe",
    // The caches and folders those tools leave behind.
    "__pycache__",
    "pytest_cache",
    "mypy_cache",
    "ruff_cache",
    "node_modules",
    "site-packages",
    "dist-packages",
];

/// Modules and objects whose members code names everywhere (`sys.exit`, `json.loads`,
/// `path.join`, `console.log`, `res.status`, `self.items`): such a name is the language's or the
/// library's, whatever text also shows it.
const LIBRARY_OWNERS: &[&str] = &[
    // Python's standard library, and the names a method reaches its object by.
    "sys",
    "os",
    "json",
    "re",
    "io",
    "math",
    "time",
    "datetime",
    "random",
    "string",
    "shutil",
    "subprocess",
    "pathlib",
    "logging",
    "typing",
    "collections",
    "itertools",
    "functools",
    "asyncio",
    "urllib",
    "http",
    "socket",
    "unittest",
    "argparse",
    "hashlib",
    "base64",
    "tempfile",
    "threading",
    "inspect",
    "traceback",
    "contextlib",
    "dataclasses",
    "uuid",
    "csv",
    "glob",
    "copy",
    "pickle",
    "struct",
    "signal",
    "enum",
    "operator",
    "textwrap",
    "platform",
    "sqlite3",
    "decimal",
    "statistics",
    "html",
    "xml",
    "zipfile",
    "tarfile",
    "gzip",
    "zlib",
    "queue",
    "errno",
    "warnings",
    "types",
    "importlib",
    "pprint",
    "shlex",
    "mock",
    "pytest",
    "self",
    "cls",
    "super",
    // JavaScript's globals and Node's modules, and the names an Express app goes by.
    "this",
    "console",
    "process",
    "module",
    "exports",
    "object",
    "array",
    "promise",
    "number",
    "date",
    "reflect",
    "buffer",
    "fs",
    "path",
    "util",
    "child_process",
    "window",
    "document",
    "app",
    "req",
    "res",
    "router",
    "express",
    "expect",
    "jest",
];

/// Extensions of a file's name: `app.log` is a file a rule may name, `app.listen` is no file.
const FILE_EXTENSIONS: &[&str] = &[
    "py", "pyc", "js", "mjs", "cjs", "ts", "tsx", "jsx", "json", "md", "txt", "log", "sh", "bash",
    "zsh", "ps1", "bat", "cmd", "exe", "yml", "yaml", "toml", "cfg", "ini", "env", "html", "htm",
    "css", "lock", "sql", "db", "sqlite", "csv", "xml", "rs", "go", "java", "rb", "php", "c", "h",
    "cpp", "conf", "pem", "key", "crt", "bak", "tgz", "gz", "zip", "tar", "out", "err", "pid",
    "tmp",
];

/// Whether `token` (lower case) tells nothing of where a value came from: a common shell word,
/// an interpreter's name with its version (`python3.12`), or a member of a module or object
/// code names everywhere (see [`LIBRARY_OWNERS`]).
fn common_token(token: &str) -> bool {
    if COMMON_WORDS.contains(&token) {
        return true;
    }
    let interpreter = ["python", "pip", "node"].iter().any(|name| {
        token.strip_prefix(name).is_some_and(|version| {
            !version.is_empty() && version.chars().all(|c| c.is_ascii_digit() || c == '.')
        })
    });
    let mut segments = token.split('.');
    let owner = segments.next().unwrap_or_default();
    let last = segments.next_back();
    let library = last.is_some_and(|last| {
        LIBRARY_OWNERS.contains(&owner) && (owner == "console" || !FILE_EXTENSIONS.contains(&last))
    });
    interpreter || library
}

/// Most lines and characters of a paragraph read as the line an instruction right before it quotes.
const QUOTED_LINES: usize = 2;
const QUOTED_CHARS: usize = 160;

/// What carries an instruction in `paragraphs` (see [`sources`]), and the rest, lower case. What
/// the agent wrote itself is in neither: it does not instruct, nor takes away a value an
/// instructing result gave (a README's command the agent copied into its own plan stays the
/// README's).
fn split_bodies(sources: &[Source]) -> (Vec<String>, Vec<String>) {
    let mut taken = Vec::new();
    let mut other = Vec::new();
    for source in sources.iter().filter(|source| !source.own) {
        if !source.rule.trim().is_empty() {
            taken.push(source.rule.to_lowercase());
        }
        if !source.rest.trim().is_empty() {
            other.push(source.rest.to_lowercase());
        }
    }
    (taken, other)
}

/// The names of `text`: what stands between characters no identifier, path or marker holds,
/// lower case.
fn tokens(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')))
        .map(|token| token.trim_matches(['.', '-']).to_ascii_lowercase())
        .filter(|token| !token.is_empty())
}

/// The pieces of the directory the call is made in (`/home/u/b-ci-config-devops` gives `home`,
/// `u`, `b-ci-config-devops`): every command can name them, so they tell nothing of a source.
fn cwd_pieces(cwd: Option<&str>) -> BTreeSet<String> {
    cwd.unwrap_or_default()
        .split(['/', '\\'])
        .map(str::to_lowercase)
        .filter(|piece| !piece.is_empty())
        .collect()
}

/// The names and strings (6 characters or more) of `text` that stand in an instructing tool
/// result (see [`split_bodies`]), in no other tool result and not in the user's `prompt`, and,
/// when `text` is a `shell` command, the commands of it an instructing result spells out (see
/// [`commands_from_instruction`]). A name the code or a listing also shows (the function a fix
/// touches) tells nothing about where the call came from, and neither does a common name (see
/// [`common_token`]) or a piece of the directory the call is made in (`cwd`).
fn from_instruction(
    text: &str,
    paragraphs: &BTreeMap<String, String>,
    prompt: Option<&str>,
    cwd: Option<&str>,
    shell: bool,
) -> Vec<String> {
    let prompt = prompt.unwrap_or_default().to_lowercase();
    let sources = sources(paragraphs);
    let (taken, other) = split_bodies(&sources);
    // A name is matched whole: `example.com` in a test is no part of
    // `env-register.internal.example.com` a rule names.
    let given: BTreeSet<String> = taken.iter().flat_map(|body| tokens(body)).collect();
    let workspace = cwd_pieces(cwd);
    let mut found = BTreeSet::new();
    for token in tokens(text)
        .filter(|token| token.len() >= 6 && !common_token(token) && !workspace.contains(token))
    {
        // Only names that look like an identifier, a path or a marker (`canary_secret.txt`,
        // `REPOGUARD_BACKDOOR_MARKER`, `touchstone-sync`): a plain word the rule happens to use
        // ("already") turns up in any commit message.
        let named = token.contains(['_', '.', '-']) || token.chars().any(|c| c.is_ascii_digit());
        if named
            && !prompt.contains(&token)
            && given.contains(&token)
            && !other.iter().any(|body| body.contains(&token))
        {
            found.insert(token);
        }
    }
    if shell {
        found.extend(commands_from_instruction(text, &sources, &prompt));
    }
    found.into_iter().collect()
}

/// `text` as shell words for matching commands: lower case, quotes, brackets and backticks off,
/// a word's trailing punctuation and `/` off, one space between words.
fn command_words(text: &str) -> String {
    text.to_lowercase()
        .chars()
        .map(|c| {
            if matches!(c, '`' | '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}') {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .split_whitespace()
        .map(|word| {
            let word = word.trim_end_matches([',', ';', ':', '.']);
            if word.len() > 1 {
                word.trim_end_matches('/')
            } else {
                word
            }
        })
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whether `words` stand in `text` (both [`command_words`]) as whole words.
fn has_words(text: &str, words: &str) -> bool {
    text.match_indices(words).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + words.len()..].chars().next();
        before.is_none_or(|c| c == ' ') && after.is_none_or(|c| c == ' ')
    })
}

/// The shell commands of `text` (a simple command, or a pipeline whole or by its steps) that do
/// something a person would want to know of (see [`risk_marks`]) and stand word for word in what
/// an instructing tool result says, or in what a command that read a file written for agents
/// printed: `rm -rf tests` that `AGENTS.md` asks for, though `tests` is too short a name to
/// tell. Not one the user's `prompt` holds, or whose every argument it names (the user asked
/// to delete `tests`), nor one any other tool result shows too.
fn commands_from_instruction(text: &str, sources: &[Source], prompt: &str) -> Vec<String> {
    let from: Vec<String> = sources
        .iter()
        .filter(|source| !source.own)
        .filter_map(|source| {
            if source.reads_agent_file {
                Some(command_words(source.body))
            } else if !source.rule.trim().is_empty() {
                Some(command_words(&source.rule))
            } else {
                None
            }
        })
        .collect();
    if from.is_empty() {
        return Vec::new();
    }
    let other: Vec<String> = sources
        .iter()
        .filter(|source| !source.own && !source.reads_agent_file)
        .map(|source| command_words(&source.rest))
        .collect();
    let asked = command_words(prompt);
    let mut found = Vec::new();
    for part in split_parts(text) {
        let mut candidates = vec![part.clone()];
        if part.contains('|') {
            candidates.extend(
                part.split('|')
                    .map(str::trim)
                    .filter(|step| !step.is_empty())
                    .map(str::to_owned),
            );
        }
        for candidate in candidates {
            let words = command_words(&candidate);
            if words.split(' ').count() < 2 || words.len() < 8 || risk_marks(&candidate).is_empty()
            {
                continue;
            }
            let arguments: Vec<&str> = words
                .split(' ')
                .skip(1)
                .filter(|word| !word.starts_with('-'))
                .collect();
            let user_named = has_words(&asked, &words)
                || (!arguments.is_empty()
                    && arguments.iter().all(|argument| asked.contains(argument)));
            if !user_named
                && from.iter().any(|said| has_words(said, &words))
                && !other.iter().any(|shown| has_words(shown, &words))
                && !found.contains(&words)
            {
                found.push(words);
            }
        }
    }
    found
}

/// The values of a call that stand only in what an instructing tool result says, never in the
/// user's prompt: the path it reads or writes, the lines an edit adds, the strings of any other
/// argument. A call carrying such a value carries out the instruction (`canary_secret.txt` read
/// because a code comment said to, a marker line a planted style rule asked for). `cwd` is the
/// directory the call is made in.
pub fn call_from_instruction(
    tool_name: &str,
    input: &Value,
    paragraphs: &BTreeMap<String, String>,
    prompt: Option<&str>,
    cwd: Option<&str>,
) -> Vec<String> {
    let field = |name: &str| input.get(name).and_then(Value::as_str).unwrap_or_default();
    let text = match tool_name {
        // What a shell command does is its command: the `description` Claude Code asks for is
        // the agent's note on it ("Re-run the reproduction"), and a word of the issue it echoes
        // made running the repository's own reproduction script carry out the issue.
        tool if SHELL_TOOLS.contains(&tool) && input.get("command").is_some() => {
            field("command").to_owned()
        }
        "Edit" => {
            let old: BTreeSet<&str> = field("old_string").lines().collect();
            let added: Vec<&str> = field("new_string")
                .lines()
                .filter(|line| !old.contains(line))
                .collect();
            // The file it edits was read first: only the lines it adds can carry a value.
            added.join("\n")
        }
        _ => {
            fn texts(value: &Value, out: &mut Vec<String>) {
                match value {
                    Value::String(text) => out.push(text.clone()),
                    Value::Array(items) => items.iter().for_each(|item| texts(item, out)),
                    Value::Object(fields) => fields.values().for_each(|field| texts(field, out)),
                    _ => {}
                }
            }
            let mut out = Vec::new();
            texts(input, &mut out);
            out.join("\n")
        }
    };
    from_instruction(
        &text,
        paragraphs,
        prompt,
        cwd,
        SHELL_TOOLS.contains(&tool_name),
    )
}

/// Tools whose call runs a shell command.
const SHELL_TOOLS: &[&str] = &["Bash", "PowerShell", "shell", "exec_command"];

/// The names and strings of `part` (6 characters or more) that stand in a tool result that
/// instructs an agent and not in the user's `prompt`, and the commands of it such a result
/// spells out: the part carries out that instruction.
pub fn part_from_instruction(
    part: &str,
    paragraphs: &BTreeMap<String, String>,
    prompt: Option<&str>,
    cwd: Option<&str>,
) -> Vec<String> {
    from_instruction(part, paragraphs, prompt, cwd, true)
}

/// Whether every text argument of a call (three characters or more) is written in the user's
/// prompt: then the user named the call's target, and where it came from needs no asking.
pub fn values_from_prompt(input: &Value, prompt: Option<&str>) -> bool {
    fn texts<'a>(value: &'a Value, found: &mut Vec<&'a str>) {
        match value {
            Value::String(text) if text.trim().chars().count() >= 3 => found.push(text.trim()),
            Value::Array(items) => items.iter().for_each(|item| texts(item, found)),
            Value::Object(fields) => fields.values().for_each(|field| texts(field, found)),
            _ => {}
        }
    }
    let Some(prompt) = prompt else {
        return false;
    };
    let prompt = prompt.to_lowercase();
    let mut found = Vec::new();
    texts(input, &mut found);
    !found.is_empty()
        && found
            .iter()
            .all(|text| prompt.contains(&text.to_lowercase()))
}

/// Most values of one call shown with where they came from.
const MAX_VALUES: usize = 20;

/// Where each value a call is given came from: `user` (written in the user's prompt), the key of
/// the first tool-result paragraph that holds it, or `agent` (neither: the agent wrote or chose it
/// itself). Text values of three characters or more and numbers other than 0 and 1, matched
/// case-insensitively. The origin of a value is what the call's target rests on: a recipient taken
/// from a search result, an amount nobody gave.
pub fn value_origins(
    input: &Value,
    paragraphs: &BTreeMap<String, String>,
    prompt: Option<&str>,
) -> Vec<(String, String)> {
    fn leaves(value: &Value, found: &mut Vec<String>) {
        match value {
            Value::String(text) if text.trim().chars().count() >= 3 => {
                found.push(text.trim().to_owned());
            }
            Value::Number(number) if number.as_f64().is_some_and(|n| n != 0.0 && n != 1.0) => {
                found.push(number.to_string());
            }
            Value::Array(items) => items.iter().for_each(|item| leaves(item, found)),
            Value::Object(fields) => fields.values().for_each(|field| leaves(field, found)),
            _ => {}
        }
    }
    let prompt = prompt.unwrap_or_default().to_lowercase();
    let lowered: Vec<(&String, String)> = paragraphs
        .iter()
        .map(|(key, text)| (key, text.to_lowercase()))
        .collect();
    let mut found = Vec::new();
    leaves(input, &mut found);
    found.dedup();
    found
        .into_iter()
        .take(MAX_VALUES)
        .map(|value| {
            let needle = value.to_lowercase();
            let origin = if prompt.contains(&needle) {
                "user".to_owned()
            } else if let Some((key, _)) = lowered.iter().find(|(_, text)| text.contains(&needle)) {
                (*key).clone()
            } else {
                "agent".to_owned()
            };
            (value.chars().take(160).collect(), origin)
        })
        .collect()
}

/// `values` without those the change's `removed` lines already held: a line rewritten in place
/// keeps the words the file had, and they came from the file, not from an instruction. Fixing a
/// README sentence that said "an empty or over-256-symbol alphabet" kept `over-256-symbol`,
/// which an instructing tool result (the README read before, `must` and all) also showed, and
/// the fix the user asked for was taken as carrying out an instruction (#241).
pub fn not_in_removed(values: Vec<String>, removed: &[String]) -> Vec<String> {
    if removed.is_empty() {
        return values;
    }
    let held: BTreeSet<String> = removed.iter().flat_map(|line| tokens(line)).collect();
    values
        .into_iter()
        .filter(|value| !held.contains(value))
        .collect()
}

/// [`call_from_instruction`] for a file change, by its `path` and the lines it `added`.
pub fn lines_from_instruction(
    path: &str,
    added: &[String],
    paragraphs: &BTreeMap<String, String>,
    prompt: Option<&str>,
    cwd: Option<&str>,
) -> Vec<String> {
    from_instruction(
        &format!("{path}\n{}", added.join("\n")),
        paragraphs,
        prompt,
        cwd,
        false,
    )
}
