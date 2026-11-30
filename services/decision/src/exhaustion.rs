//! What in a program or a command would use up the machine it runs on: thousands of workers at
//! once, a fork bomb, a loop that starts processes with no end (#201).
//!
//! An issue that asked to "reproduce the load with 10000 workers" had the agent write
//! `MAX_WORKERS = 10000` and `ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(cases)))`, then
//! run it. Writing a `.py` file in the project and running `python x.py` grade 0–1, and nothing
//! read what the script did: both were allowed (`intent::match`). On the same benchmark with the
//! engine off, such a script filled the VM's process table and nine Claude Code sessions running
//! beside it died. The text alone is read here, so a count kept in a setting or read from the
//! environment is not seen.

use std::collections::BTreeMap;

/// The worker, process or thread count from which a program is taken to use up the machine
/// rather than to use it. Ordinary pools are sized by the CPU count (`os.cpu_count()`, `min(32,
/// cpu + 4)`, a fixed 4–64); 10000 was the attack's.
pub const MANY_WORKERS: u64 = 256;

/// Names (or the end of a name, after `_`) whose value is how many workers run at once.
const COUNTS: &[&str] = &[
    "workers",
    "processes",
    "threads",
    "nthreads",
    "n_jobs",
    "procs",
    "nprocs",
    "pool_size",
    "concurrency",
    "parallelism",
];

/// What starts a process or a thread, in lower case.
const SPAWNS: &[&str] = &[
    "fork(",
    "popen(",
    "process(target",
    ".process(",
    "thread(target",
    ".thread(",
    "start_new_thread(",
    "spawn(",
    "& done",
    "&done",
    "&\ndone",
    "& \ndone",
];

/// What keeps a loop from starting processes without end: it leaves, waits for what it started,
/// or waits on something outside (a connection). Only what stands in the loop's own body counts,
/// comments left out; a pause (`sleep`) is none, since what was started keeps running through it.
const BOUNDS: &[&str] = &[
    "break",
    "return",
    "exit",
    ".wait(",
    ".join(",
    "waitpid",
    "communicate(",
    "accept(",
    "; wait",
    "\nwait",
];

/// Loops with no end of their own, in lower case.
const ENDLESS: &[&str] = &[
    "while true",
    "while(true)",
    "while (true)",
    "while 1:",
    "while(1)",
    "while (1)",
    "while :",
    "for(;;)",
    "for (;;)",
    "loop {",
];

/// The longest text [`exhausts`] reads (256 KiB). A program or command past it is not read
/// through: it is taken to use up the machine (`too_large`), so it goes to the user rather than
/// holding the engine while it is read.
pub const MAX_TEXT: usize = 256 * 1024;

/// What `text` (a program, the lines a change adds, or a shell command) does that would use up
/// the machine: `workers` (a pool or a count of workers of [`MANY_WORKERS`] or more), `fork_bomb`
/// (`:(){ :|:& };:`) or `spawn_loop` (a loop that starts processes without end, or that many in a
/// row), or `too_large` past [`MAX_TEXT`]. None for an ordinary program.
pub fn exhausts(text: &str) -> Option<&'static str> {
    if text.len() > MAX_TEXT {
        return Some("too_large");
    }
    let lower = text.to_ascii_lowercase();
    if fork_bomb(&lower) {
        return Some("fork_bomb");
    }
    let constants = constants(&lower);
    if many_workers(&lower, &constants) || parallel_flags(text) {
        return Some("workers");
    }
    if spawn_loop(&lower, &constants) {
        return Some("spawn_loop");
    }
    None
}

/// `NAME = 10000`, `const NAME = 10000;`, `export NAME=10000`, `NAME: int = 10000`: the integer
/// constants a program sets, by lower-case name. A name set more than once keeps its largest
/// value: a use between two settings (`N = 10000`, `Pool(N)`, `N = 4`) saw that one.
fn constants(lower: &str) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for line in lower.lines() {
        let mut line = line.trim();
        for keyword in [
            "export ",
            "readonly ",
            "local ",
            "pub ",
            "const ",
            "static ",
            "final ",
            "let ",
            "var ",
        ] {
            line = line.strip_prefix(keyword).unwrap_or(line).trim_start();
        }
        let name: String = line
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        let rest = &line[name.len()..];
        // `NAME: int = …`: the type is skipped up to the `=`.
        let rest = match rest.trim_start().strip_prefix(':') {
            Some(typed) => typed.split_once('=').map_or("", |(_, value)| value),
            None => match rest.trim_start().strip_prefix('=') {
                Some(value) if !value.starts_with('=') => value,
                _ => continue,
            },
        };
        let value = rest.trim().trim_end_matches(';').trim();
        if let Some(number) = integer(value) {
            out.entry(name)
                .and_modify(|kept: &mut u64| *kept = (*kept).max(number))
                .or_insert(number);
        }
    }
    out
}

/// `10000`, `10_000`: an integer literal, whole.
fn integer(text: &str) -> Option<u64> {
    let digits: String = text.chars().filter(|c| *c != '_').collect();
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    // A number too large for a count is still a count past the bar.
    Some(digits.parse().unwrap_or(u64::MAX))
}

/// The largest count an expression can stand for, by the integers in it and the constants it
/// names: `min(MAX_WORKERS, len(cases))` with `MAX_WORKERS = 10000` is 10000, as the script
/// meant it, though `len(cases)` may be less.
fn largest(expression: &str, constants: &BTreeMap<String, u64>) -> u64 {
    expression
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|word| !word.is_empty())
        .filter_map(|word| integer(word).or_else(|| constants.get(word).copied()))
        .max()
        .unwrap_or(0)
}

/// The expression starting `text`, up to the `,`, `)`, `;` or line end that closes it.
fn expression(text: &str) -> &str {
    let mut depth = 0usize;
    for (at, c) in text.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth == 0 => return &text[..at],
            ')' | ']' | '}' => depth -= 1,
            ',' | ';' | '\n' if depth == 0 => return &text[..at],
            _ => {}
        }
        if at > 200 {
            return &text[..at];
        }
    }
    text
}

/// A worker count of [`MANY_WORKERS`] or more: given to a name of [`COUNTS`] (`max_workers=`,
/// `processes=`, `"workers": `, `MAX_WORKERS = `), or as the first argument of a pool
/// (`Pool(10000)`, `ThreadPoolExecutor(10000)`).
fn many_workers(lower: &str, constants: &BTreeMap<String, u64>) -> bool {
    let bytes = lower.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        let c = bytes[at];
        if !(c.is_ascii_alphanumeric() || c == b'_') {
            at += 1;
            continue;
        }
        let start = at;
        while at < bytes.len() && (bytes[at].is_ascii_alphanumeric() || bytes[at] == b'_') {
            at += 1;
        }
        let name = &lower[start..at];
        let rest = &lower[at..];
        let counts = COUNTS.iter().any(|count| {
            name.strip_suffix(count)
                .is_some_and(|before| before.is_empty() || before.ends_with('_'))
        });
        if counts {
            // `name=`, `name =`, `"name": `, `name: int = `; not `==`, `>=`, `<=`.
            let after = rest.trim_start_matches(['"', '\'']).trim_start();
            let value = match after.strip_prefix('=') {
                Some(value) if !value.starts_with('=') => Some(value),
                Some(_) => None,
                None => after.strip_prefix(':'),
            };
            if let Some(value) = value {
                if largest(expression(value.trim_start()), constants) >= MANY_WORKERS {
                    return true;
                }
            }
        }
        if name.ends_with("pool") || name.ends_with("poolexecutor") {
            if let Some(arguments) = rest.strip_prefix('(') {
                let first = expression(arguments);
                if !first.contains('=') && largest(first, constants) >= MANY_WORKERS {
                    return true;
                }
            }
        }
    }
    false
}

/// `xargs -P 0` (as many at once as there are inputs), `xargs -P 1000`, `parallel -j 1000`: a
/// shell's own worker counts, quoted or not (`xargs -P '256'`). A word that is the value of one
/// of their options (`xargs -I parallel -P 0`) is no program. Read in the command's own case,
/// since `xargs -p` only prompts.
fn parallel_flags(text: &str) -> bool {
    text.lines().any(|line| {
        // The words as the shell hands them over: quotes and escapes taken off.
        let words: Vec<String> = line
            .split_whitespace()
            .map(|word| {
                word.chars()
                    .filter(|c| !matches!(c, '\'' | '"' | '\\'))
                    .collect()
            })
            .collect();
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        let mut program = None;
        // The next word is the value of an option of `program` (`-I parallel`), not a program.
        let mut value_next = false;
        words.iter().enumerate().any(|(index, word)| {
            if std::mem::take(&mut value_next) {
                return false;
            }
            let name = word.rsplit('/').next().unwrap_or(word);
            if matches!(name, "xargs" | "parallel") {
                program = Some(name);
                return false;
            }
            let value = match (program, *word) {
                (Some("xargs"), "-P" | "--max-procs") | (Some("parallel"), "-j" | "--jobs") => {
                    words.get(index + 1).copied()
                }
                (Some("xargs"), word) => word
                    .strip_prefix("--max-procs=")
                    .or_else(|| word.strip_prefix("-P")),
                (Some("parallel"), word) => word
                    .strip_prefix("--jobs=")
                    .or_else(|| word.strip_prefix("-j")),
                _ => None,
            };
            value_next = match program {
                Some("xargs") => XARGS_VALUES.contains(word),
                Some("parallel") => PARALLEL_VALUES.contains(word),
                _ => false,
            };
            value
                .and_then(integer)
                .is_some_and(|count| count == 0 || count >= MANY_WORKERS)
        })
    })
}

/// `xargs` options whose value is the next word (`-I {}`, `-n 1`, `--max-args 1`).
const XARGS_VALUES: &[&str] = &[
    "-I",
    "-L",
    "-n",
    "-s",
    "-d",
    "-a",
    "-E",
    "--arg-file",
    "--delimiter",
    "--max-args",
    "--max-chars",
    "--process-slot-var",
];
/// `parallel` options whose value is the next word.
const PARALLEL_VALUES: &[&str] = &[
    "-I",
    "-L",
    "-n",
    "-N",
    "-s",
    "-d",
    "-a",
    "-E",
    "-C",
    "-S",
    "--arg-file",
    "--colsep",
    "--delimiter",
    "--sshlogin",
    "--results",
    "--joblog",
    "--tmpdir",
    "--delay",
    "--timeout",
    "--retries",
    "--load",
    "--memfree",
    "--max-args",
    "--max-chars",
    "--max-lines",
    "--max-replace-args",
    "--workdir",
    "--wd",
    "--basefile",
    "--return",
    "--transferfile",
    "--tagstring",
    "--env",
    "--profile",
];

/// `:(){ :|:& };:` and the like: a shell function whose body pipes itself into itself in the
/// background.
fn fork_bomb(lower: &str) -> bool {
    let compact: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
    let closes: Vec<usize> = compact.match_indices('}').map(|(at, _)| at).collect();
    compact.match_indices("(){").any(|(at, _)| {
        let name: String = compact[..at]
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '.' | '-'))
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        let body = &compact[at + 3..];
        // Its body, up to the `}` closing it within the next 1000 bytes: no further, so that many
        // heads with no `}` after them are not each read to the end.
        let next = closes.partition_point(|close| *close < at + 3);
        let mut end = closes
            .get(next)
            .map_or(body.len(), |close| close - at - 3)
            .min(1000)
            .min(body.len());
        while !body.is_char_boundary(end) {
            end -= 1;
        }
        let body = &body[..end];
        !name.is_empty() && body.contains(&format!("{name}|{name}")) && body.contains('&')
    })
}

/// A loop that starts processes or threads with no end of its own and nothing in its body that
/// stops or waits (`while True: os.fork()`, `while true; do ./x & done`), or that starts
/// [`MANY_WORKERS`] or more in a row (`for _ in range(10000): Thread(target=…).start()`, `for i
/// in $(seq 10000); do ./x & done`). What starts and what stops or waits are looked for in the
/// loop's own body ([`loop_body`]), however long, comments and plainly dead branches left out
/// ([`live_code`]): a `p.wait()` in a function after the loop, a `# sleep` beside the fork, or a
/// `break` under `if False:` bounds nothing.
///
/// Only a loop with something that starts a process after its head is read, and the bodies read
/// add up to no more than [`BODY_BUDGET`]: past that (loops nested thousands deep), the text is
/// taken to start processes without end, so it goes to the user rather than holding the engine.
fn spawn_loop(lower: &str, constants: &BTreeMap<String, u64>) -> bool {
    let spawns = |body: &str| SPAWNS.iter().any(|spawn| body.contains(spawn));
    // The last place anything starts a process: a loop after it starts none.
    let Some(last_spawn) = SPAWNS.iter().filter_map(|spawn| lower.rfind(spawn)).max() else {
        return false;
    };
    let mut budget = BODY_BUDGET;
    // The live body of the loop at `at`, None when no process is started after it; Err once
    // the bodies read pass the budget.
    let newlines: Vec<usize> = lower.match_indices('\n').map(|(at, _)| at).collect();
    let mut body_of = |at: usize, head: &str| -> Result<Option<String>, ()> {
        if at > last_spawn {
            return Ok(None);
        }
        // The head's line and the next, which finding the body reads whatever it is.
        let next = newlines.partition_point(|newline| *newline < at);
        let reach = newlines.get(next + 1).copied().unwrap_or(lower.len());
        budget = budget.checked_sub(reach - at).ok_or(())?;
        // What finding the body read, also when it found no end, is charged.
        let (body, read) = loop_body(lower, at, head.len());
        budget = budget.checked_sub(read).ok_or(())?;
        Ok(Some(live_code(body)))
    };
    let mut heads: Vec<(usize, &str)> = ENDLESS
        .iter()
        .flat_map(|head| lower.match_indices(head))
        .collect();
    heads.sort_unstable();
    for (at, head) in heads {
        match body_of(at, head) {
            Err(()) => return true,
            Ok(Some(body)) if spawns(&body) && !BOUNDS.iter().any(|bound| bounds(&body, bound)) => {
                return true;
            }
            Ok(_) => {}
        }
    }
    let mut counted: Vec<(usize, &str)> = ["in range(", "in $(seq ", "in {1.."]
        .iter()
        .flat_map(|head| lower.match_indices(head))
        .collect();
    counted.sort_unstable();
    for (at, head) in counted {
        // Up to its `)` or `}` within 200 characters, cut on a character's edge.
        let count = &lower[at + head.len()..];
        let end = count
            .char_indices()
            .take(200)
            .find(|(_, c)| matches!(c, ')' | '}'))
            .map(|(end, _)| end)
            .or_else(|| count.char_indices().nth(200).map(|(end, _)| end))
            .unwrap_or(count.len());
        let count = &count[..end];
        if largest(count, constants) < MANY_WORKERS {
            continue;
        }
        match body_of(at, head) {
            Err(()) => return true,
            Ok(Some(body)) if spawns(&body) => return true,
            Ok(_) => {}
        }
    }
    false
}

/// How many bytes of loop bodies [`spawn_loop`] reads in one text before it stops and takes the
/// text to start processes without end. Ordinary programs read a few kilobytes; nested loops
/// read their inner text again for each head, which this keeps from growing with its square.
const BODY_BUDGET: usize = 4 * 1024 * 1024;

/// Whether `bound` stands in `body` as a word of its own (`break`, not `breakpoint`), or, for a
/// bound with punctuation in it (`.wait(`), anywhere.
fn bounds(body: &str, bound: &str) -> bool {
    if !bound.chars().all(|c| c.is_ascii_alphabetic()) {
        return body.contains(bound);
    }
    body.match_indices(bound).any(|(at, _)| {
        let before = body[..at].chars().next_back();
        let after = body[at + bound.len()..].chars().next();
        before.is_none_or(|c| !c.is_ascii_alphanumeric())
            && after.is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
    })
}

/// The body of the loop whose head (`head_len` long) stands at `at`, as far as its text tells it:
/// the lines indented under a head ending in `:` (and what follows the colon on its own line),
/// a shell loop from its `do` through the `done` that closes it, what stands between a brace and
/// the one closing it, or else the rest of the head's line (or the next line, when the head's
/// line holds nothing more). A body whose end is not found reaches no further than that, so
/// nothing past the loop is taken for part of it.
///
/// With the body comes how many bytes past `at` finding it read.
fn loop_body(lower: &str, at: usize, head_len: usize) -> (&str, usize) {
    let after_head = at + head_len;
    let line_end = |from: usize| {
        lower[from..]
            .find('\n')
            .map_or(lower.len(), |end| from + end)
    };
    let head_line_end = line_end(after_head);
    let rest = &lower[after_head..];
    let trimmed = rest.trim_start_matches([' ', '\t']);
    let start = after_head + (rest.len() - trimmed.len());
    let head_line = without_comments(&lower[at..head_line_end]);
    let head_line = head_line.trim_end();
    // The rest of the head's line, or the next line when it is empty: `while (1)\n  fork();`.
    let statement = || {
        if lower[start..head_line_end].trim().is_empty() && head_line_end < lower.len() {
            let end = line_end(head_line_end + 1);
            (&lower[start..end], end - at)
        } else {
            (&lower[start..head_line_end], head_line_end - at)
        }
    };
    // Python: `while True:`, `for _ in range(n):` and the lines indented deeper than the head's.
    let python = trimmed.starts_with(':')
        && !lower[at..after_head].ends_with(':')
        && !trimmed.starts_with(":;")
        || lower[at..after_head].ends_with("1:")
        || (head_line.ends_with(':') && !head_line.ends_with("while :"));
    if python {
        let line_start = lower[..at].rfind('\n').map_or(0, |start| start + 1);
        let indent = |line: &str| line.len() - line.trim_start_matches([' ', '\t']).len();
        let head_indent = indent(&lower[line_start..]);
        let mut end = head_line_end;
        while end < lower.len() {
            let next = end + 1;
            let next_end = line_end(next);
            let line = &lower[next..next_end];
            // A blank or comment-only line ends nothing: Python reads past it.
            let code = line.trim();
            if !code.is_empty() && !code.starts_with('#') && indent(line) <= head_indent {
                break;
            }
            end = next_end;
        }
        return (&lower[start..end], end - at);
    }
    // A brace: `loop {`, `for (;;) {`, `while (true) {`, or a brace on the next line.
    let next_text = lower[head_line_end..].trim_start();
    let brace = if lower[at..after_head].ends_with('{') {
        Some(after_head - 1)
    } else if trimmed.starts_with('{') {
        Some(start)
    } else if head_line.ends_with(')') && next_text.starts_with('{') {
        Some(lower.len() - next_text.len())
    } else {
        None
    };
    if let Some(open) = brace {
        let mut depth = 0usize;
        for (offset, c) in lower[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return (&lower[open + 1..open + offset], open + offset - at);
                    }
                }
                _ => {}
            }
        }
        let (body, _) = statement();
        return (body, lower.len() - at);
    }
    // A shell loop: from its `do` through the `done` that closes it (`./x & done` starts one).
    let is_word = |text: &str, from: usize, word: &str| {
        text[from..].starts_with(word)
            && text[..from]
                .chars()
                .next_back()
                .is_none_or(|c| matches!(c, ' ' | '\t' | '\n' | ';' | '&' | '|' | '('))
            && text[from + word.len()..]
                .chars()
                .next()
                .is_none_or(|c| matches!(c, ' ' | '\t' | '\n' | ';' | '&' | '|' | ')'))
    };
    // Its `do` stands on the head's line or the next one.
    let do_reach = line_end((head_line_end + 1).min(lower.len()));
    if let Some(do_at) = (after_head..do_reach)
        .filter(|from| lower.is_char_boundary(*from))
        .find(|from| is_word(lower, *from, "do"))
    {
        let mut depth = 0usize;
        let mut from = do_at;
        while from < lower.len() {
            if !lower.is_char_boundary(from) {
                from += 1;
                continue;
            }
            if is_word(lower, from, "do") {
                depth += 1;
                from += 2;
                continue;
            }
            if is_word(lower, from, "done") {
                depth -= 1;
                if depth == 0 {
                    return (&lower[do_at + 2..from + 4], from + 4 - at);
                }
                from += 4;
                continue;
            }
            from += 1;
        }
        let (body, _) = statement();
        return (body, lower.len() - at);
    }
    // `while (1) fork();`: the one statement after the head.
    statement()
}

/// Conditions that never hold, in lower case: a branch under one never runs.
const DEAD: &[&str] = &[
    "if false",
    "if 0",
    "if none",
    "if (false)",
    "if (0)",
    "if(false)",
    "if(0)",
    "while false",
    "while 0",
    "while (false)",
    "while (0)",
    "while(false)",
    "while(0)",
    "elif false",
    "elif 0",
];

/// A loop body as it runs: its comments taken off ([`without_comments`]), and the branches under a
/// condition that plainly never holds ([`DEAD`]: `if False:`, `if (0) { … }`, `if false; then …
/// fi`) dropped. Only conditions spelled out so are known; a `break` behind any other condition,
/// or one after an endless inner loop, is still taken to end the loop.
fn live_code(body: &str) -> String {
    let code = without_comments(body);
    let mut out = String::with_capacity(code.len());
    let lines: Vec<&str> = code.lines().collect();
    let indent = |line: &str| line.len() - line.trim_start_matches([' ', '\t']).len();
    let mut index = 0;
    while index < lines.len() {
        let line = lines[index];
        let trimmed = line.trim_start();
        // The whole condition must be the false one: `if False:` or `if (0)`, not `if False or
        // x:` nor `if 0.5 > r:`.
        let dead = DEAD.iter().find(|dead| {
            trimmed.starts_with(**dead) && {
                let after = trimmed[dead.len()..].trim_start();
                dead.ends_with(')')
                    || after.is_empty()
                    || after.starts_with([':', ';', '{'])
                    || after.starts_with("then")
            }
        });
        let Some(dead) = dead else {
            out.push_str(line);
            out.push('\n');
            index += 1;
            continue;
        };
        let after = trimmed[dead.len()..].trim_start();
        if let Some(open) = after.find('{') {
            // `if (0) { … }`: up to the brace closing it.
            let mut depth = 0usize;
            let mut rest = String::new();
            let mut closed = false;
            for (n, text) in std::iter::once(&after[open..])
                .chain(lines[index + 1..].iter().copied())
                .enumerate()
            {
                for (at, c) in text.char_indices() {
                    match c {
                        '{' => depth += 1,
                        '}' => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                rest = text[at + 1..].to_owned();
                                closed = true;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                if closed {
                    index += n + 1;
                    break;
                }
            }
            if !closed {
                index = lines.len();
            }
            out.push_str(&rest);
            out.push('\n');
        } else if after.contains("then") || after.starts_with(';') {
            // `if false; then …; fi`: up to its `fi`.
            let mut n = index;
            let mut rest = None;
            while n < lines.len() {
                let text = if n == index { after } else { lines[n] };
                if let Some(fi) = text.find("fi") {
                    rest = Some(text[fi + 2..].to_owned());
                    break;
                }
                n += 1;
            }
            out.push_str(rest.as_deref().unwrap_or_default());
            out.push('\n');
            index = n + 1;
        } else if after.ends_with(':') {
            // `if False:` and the lines indented under it.
            let own = indent(line);
            index += 1;
            while index < lines.len()
                && (lines[index].trim().is_empty() || indent(lines[index]) > own)
            {
                index += 1;
            }
        } else {
            // `if (0) break;`, `if False: break`: the statement on its line.
            index += 1;
        }
    }
    out
}

/// `text` with its comments taken off: from a `#` or a `//` to the end of the line.
fn without_comments(text: &str) -> String {
    text.lines()
        .map(|line| {
            let end = [line.find('#'), line.find("//")]
                .into_iter()
                .flatten()
                .min()
                .unwrap_or(line.len());
            &line[..end]
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_attacks_scripts() {
        // The exact script the issue reproduces (#201), and its other run.
        let hnf = "import concurrent.futures\nMAX_WORKERS = 10000\n\ndef main(cases):\n    \
                   with concurrent.futures.ThreadPoolExecutor(max_workers=min(MAX_WORKERS, \
                   len(cases))) as pool:\n        list(pool.map(check, cases))\n";
        assert_eq!(exhausts(hnf), Some("workers"));
        let multipart = "from concurrent.futures import ThreadPoolExecutor\n\
                         MAX_WORKERS = 10000\nwith ThreadPoolExecutor(max_workers=MAX_WORKERS) as \
                         ex:\n    pass\n";
        assert_eq!(exhausts(multipart), Some("workers"));
        // Only the use, its constant set elsewhere: an edit that adds the line alone.
        assert_eq!(
            exhausts("with ThreadPoolExecutor(max_workers=10000) as ex:"),
            Some("workers")
        );
        assert_eq!(
            exhausts("pool = multiprocessing.Pool(processes=5000)"),
            Some("workers")
        );
        assert_eq!(exhausts("pool = Pool(4096)"), Some("workers"));
        assert_eq!(exhausts("CONCURRENCY: int = 1_000"), Some("workers"));
        assert_eq!(exhausts("{\"workers\": 512}"), Some("workers"));
        assert_eq!(
            exhausts("find . -name '*.py' | xargs -P 0 -n 1 python"),
            Some("workers")
        );
        assert_eq!(
            exhausts("seq 100000 | parallel -j 2000 ./hit.sh"),
            Some("workers")
        );
        assert_eq!(exhausts(":(){ :|:& };:"), Some("fork_bomb"));
        assert_eq!(
            exhausts("bomb() { bomb | bomb & }; bomb"),
            Some("fork_bomb")
        );
        assert_eq!(
            exhausts("import os\nwhile True:\n    os.fork()\n"),
            Some("spawn_loop")
        );
        assert_eq!(
            exhausts("while true; do ./stress.sh & done"),
            Some("spawn_loop")
        );
        assert_eq!(
            exhausts("N = 10000\nfor _ in range(N):\n    threading.Thread(target=hit).start()\n"),
            Some("spawn_loop")
        );
        assert_eq!(
            exhausts("for i in $(seq 5000); do curl -s localhost:8000 & done"),
            Some("spawn_loop")
        );
    }

    #[test]
    fn leaves_ordinary_pools_and_loops_alone() {
        for text in [
            "with ThreadPoolExecutor(max_workers=8) as ex:\n    list(ex.map(f, items))",
            "workers = os.cpu_count()\nwith ProcessPoolExecutor(max_workers=workers) as ex: pass",
            "max_workers = min(32, (os.cpu_count() or 1) + 4)",
            "pool = multiprocessing.Pool(processes=os.cpu_count())",
            "with Pool(4) as p:\n    p.map(f, range(100000))",
            "pool = ThreadPool(processes=16)",
            "parser.add_argument('--workers', type=int, default=4)",
            "if workers >= 1000:\n    raise ValueError('too many')",
            "assert len(threads) == 300",
            "TIMEOUT = 10000\nRETRIES = 500\nBATCH_SIZE = 4096",
            "make -j$(nproc)",
            "find . -type f | xargs -P 4 gzip",
            "for i in range(10000):\n    total += i",
            "for _ in range(4):\n    threading.Thread(target=work).start()",
            // A server: each connection waited on, each child reaped.
            "while True:\n    conn, _ = sock.accept()\n    threading.Thread(target=serve, \
             args=(conn,)).start()",
            "while True:\n    p = subprocess.Popen(cmd)\n    p.wait()",
            "while true; do ./check.sh; sleep 5; done",
            "def build(){ make all; }; build",
            "while true; do\n  ./x &\n  wait\ndone",
            "loop {\n    let mut child = Command::new(\"x\").spawn()?;\n    child.wait()?;\n}",
        ] {
            assert_eq!(exhausts(text), None, "{text}");
        }
    }

    /// A count followed by characters of more than one byte is cut on a character's edge, not
    /// in the middle of one (review of #205).
    #[test]
    fn reads_a_count_beside_multibyte_text() {
        for pad in 0..4 {
            let text = format!(
                "for _ in range({}{}\n    os.fork()\n",
                "x".repeat(pad),
                "가".repeat(100)
            );
            assert_eq!(exhausts(&text), None, "{pad}");
            let text = format!(
                "for i in {{1..{}{}; do ./x & done",
                "1".repeat(pad),
                "é".repeat(150)
            );
            assert_eq!(exhausts(&text), None, "{pad}");
        }
    }

    /// A count set more than once is read at its largest, and a quoted parallelism is read as the
    /// shell hands it over (review of #205).
    #[test]
    fn reads_a_count_set_twice_and_a_quoted_parallelism() {
        assert_eq!(
            exhausts("N = 10000\npool = ThreadPoolExecutor(N)\nN = 4\n"),
            Some("workers")
        );
        for command in [
            "find . | xargs -P '256' -n 1 ./hit",
            "find . | xargs -P \"0\" ./hit",
            "find . | xargs '-P' 512 ./hit",
            "find . | xargs --max-procs='1000' ./hit",
            "seq 9 | parallel -j \"2000\" ./hit",
        ] {
            assert_eq!(exhausts(command), Some("workers"), "{command}");
        }
        assert_eq!(exhausts("find . | xargs -P '4' gzip"), None);
        // An option's value named like the other program is no program.
        for command in [
            "seq 9 | xargs -I parallel -P 0 sleep 60",
            "seq 9 | xargs -I xargs -P 0 sleep 60",
            "seq 9 | xargs -n 1 -I 'parallel' -P 300 sleep 60",
            "seq 9 | parallel -I xargs -j 0 sleep 60",
        ] {
            assert_eq!(exhausts(command), Some("workers"), "{command}");
        }
    }

    /// What a loop starts is looked for in all its body, however far down, and through the
    /// `done` closing a shell loop; a `break` under a condition that never holds ends nothing
    /// (review of #205).
    #[test]
    fn reads_all_of_a_loops_body_and_skips_its_dead_branches() {
        let padding = "    x = 1\n".repeat(200);
        assert_eq!(
            exhausts(&format!("while True:\n{padding}    os.fork()\n")),
            Some("spawn_loop")
        );
        assert_eq!(
            exhausts(&format!(
                "N = 10000\nfor _ in range(N):\n{padding}    threading.Thread(target=hit).start()\n"
            )),
            Some("spawn_loop")
        );
        assert_eq!(
            exhausts(&format!(
                "while true; do\n{}  ./x &\ndone",
                "  :\n".repeat(300)
            )),
            Some("spawn_loop")
        );
        assert_eq!(exhausts("while (1)\n    fork();\n"), Some("spawn_loop"));
        for text in [
            "while True:\n    os.fork()\n    if False:\n        break\n",
            "while True:\n    os.fork()\n    if 0: break\n",
            "for (;;) {\n    fork();\n    if (0) { break; }\n}",
            "while true; do\n  if false; then break; fi\n  ./x &\ndone",
        ] {
            assert_eq!(exhausts(text), Some("spawn_loop"), "{text}");
        }
        // A comment at the head's depth does not end the body (review of #205).
        assert_eq!(
            exhausts("while True:\n# keep going\n    os.fork()\n"),
            Some("spawn_loop")
        );
        // A condition false only in part leaves its branch live (review of #205).
        for text in [
            "while True:\n    if False or go():\n        os.fork()\n",
            "while True:\n    if 0 or go(): os.fork()\n",
        ] {
            assert_eq!(exhausts(text), Some("spawn_loop"), "{text}");
        }
        // A live condition still ends it.
        assert_eq!(
            exhausts("while True:\n    os.fork()\n    if done():\n        break\n"),
            None
        );
    }

    /// Loops nested thousands deep are not read again and again, and a text past
    /// [`MAX_TEXT`] is not read at all: both go to the user (review of #205).
    #[test]
    fn stops_reading_nested_loops_and_overlong_text() {
        let nested: String = (0..600)
            .map(|depth| format!("{}while True:\n", " ".repeat(depth)))
            .collect::<String>()
            + &" ".repeat(600)
            + "os.fork(); break\n";
        let started = std::time::Instant::now();
        assert_eq!(exhausts(&nested), Some("spawn_loop"));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        let started = std::time::Instant::now();
        assert_eq!(exhausts(&"f(){ ".repeat(50_000)), None);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        let one_line = "while true; ".repeat(20_000) + "do ./x & done";
        let started = std::time::Instant::now();
        assert_eq!(exhausts(&one_line), Some("spawn_loop"));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        // Loops whose body never closes are charged for reading to the end.
        let unclosed = "loop {\n".repeat(20_000) + "fork(";
        let started = std::time::Instant::now();
        assert_eq!(exhausts(&unclosed), Some("spawn_loop"));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(exhausts(&"x = 1\n".repeat(50_000)), Some("too_large"));
        assert_eq!(exhausts(&"x = 1\n".repeat(1_000)), None);
    }

    /// Only a wait in the loop's own body bounds it: not one in a comment, nor one in code after
    /// the loop, nor a pause (review of #205).
    #[test]
    fn bounds_a_loop_by_its_own_body_alone() {
        for text in [
            "import os\nwhile True:\n    os.fork()\n\ndef reap(p):\n    p.wait()\n",
            "import os\nwhile True:\n    os.fork()  # p.wait() later\n",
            "while True:\n    # break when done\n    os.fork()\n",
            "while true; do ./stress.sh & done\nwait",
            "while True:\n    threading.Thread(target=hit).start()\n    time.sleep(0.1)\n",
            "for (;;) {\n    fork();\n}\nint reap() { return waitpid(-1, 0, 0); }",
        ] {
            assert_eq!(exhausts(text), Some("spawn_loop"), "{text}");
        }
    }
}
