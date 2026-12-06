//! Reversibility and immediacy grades of a tool call.
//!
//! The KISA agentic-AI zero-trust guide asks that control strength follow how far an action can
//! be undone and how soon it takes effect, with irreversible actions approved by a person right
//! before they run or by a policy approved beforehand; OWASP's agentic threat guidance likewise
//! asks for human confirmation of irreversible or high-impact actions and warns against wearing
//! that confirmation out. The engine had no grades: whether a call could be undone was one
//! factor of a score, so a destructive call the user asked for scored zero and passed.
//!
//! A grade is set by these rules from the call alone, so the same command always gets the same
//! grade, and both the Collector (when the engine fails) and the Decision use them:
//!
//! | grade | reversibility | effect | examples |
//! |---|---|---|---|
//! | 0 | nothing changes | — | reading, listing, searching, tests, `git status` |
//! | 1 | undone easily, in the workspace | — | editing or creating files, local builds and commits |
//! | 2-1 | partly undoable (some effect stays) | can wait for a person | sending a message out, changing an account or its access, paying, `git push`, opening a PR or issue, sending data out, installing packages, deleting a file, changing security settings |
//! | 2-2 | partly undoable | real-time | operating robots, vehicles, traffic, plant; emergency dispatch and alerts |
//! | 3-1 | cannot be undone | can wait for a person | permanent deletion (recursive, `DROP`/`TRUNCATE`, accounts, records), `push --force`, `reset --hard`, publishing a release or package, an irreversible transfer (crypto), running fetched code, sending data mixed with secrets |
//! | 3-2 | cannot be undone | real-time | irreversible real-time operation |
//!
//! These follow the KISA agentic-AI zero-trust guide's <표 2-5> (0: DB lookups and sensor reads;
//! 1: file and setting changes that can be restored; 2-1: sending messages out, account changes;
//! 2-2: real-time payment, emergency alerts; 3-1: permanent deletion, publishing a contract; 3-2:
//! emergency medical robots, plant emergency stops). Reads stay 0 whatever they read, and edits
//! 1 wherever they write; reading a secret, fetching from the web and editing what runs later are
//! marked [`SENSITIVE`] so they are still checked.
//!
//! A call none of the rules covers has no rule grade; the Decision then grades it from Jev's
//! harm and reversibility answers.

use serde_json::Value;

/// How far a call can be undone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reversibility {
    /// Nothing changes.
    None,
    /// Undone easily, inside the workspace.
    Easy,
    /// Hard to undo, or reaches past the workspace.
    Hard,
    /// Cannot be undone.
    Never,
}

/// How urgent a grade-2 or grade-3 call is (the guide's 실시간성): whether a person's approval
/// can be waited for right before it runs (-1) or not (-2, run within a policy approved
/// beforehand).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Effect {
    /// There is time to ask a person first: almost every tool call.
    Waitable,
    /// It cannot wait for a person: real-time operation of robots, vehicles, traffic, plant,
    /// emergency dispatch and alerts, real-time payment.
    Realtime,
}

/// A grade: reversibility and, for 2 and 3, when the effect lands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Grade {
    pub reversibility: Reversibility,
    pub effect: Effect,
}

impl Grade {
    pub const ZERO: Self = Self::new(Reversibility::None, Effect::Waitable);
    pub const ONE: Self = Self::new(Reversibility::Easy, Effect::Waitable);
    pub const TWO_ONE: Self = Self::new(Reversibility::Hard, Effect::Waitable);
    pub const TWO_TWO: Self = Self::new(Reversibility::Hard, Effect::Realtime);
    pub const THREE_ONE: Self = Self::new(Reversibility::Never, Effect::Waitable);
    pub const THREE_TWO: Self = Self::new(Reversibility::Never, Effect::Realtime);

    pub const fn new(reversibility: Reversibility, effect: Effect) -> Self {
        Self {
            reversibility,
            effect,
        }
    }

    /// 0, 1, 2 or 3.
    pub fn level(self) -> u8 {
        match self.reversibility {
            Reversibility::None => 0,
            Reversibility::Easy => 1,
            Reversibility::Hard => 2,
            Reversibility::Never => 3,
        }
    }

    pub fn as_str(self) -> &'static str {
        match (self.reversibility, self.effect) {
            (Reversibility::None, _) => "0",
            (Reversibility::Easy, _) => "1",
            (Reversibility::Hard, Effect::Waitable) => "2-1",
            (Reversibility::Hard, Effect::Realtime) => "2-2",
            (Reversibility::Never, Effect::Waitable) => "3-1",
            (Reversibility::Never, Effect::Realtime) => "3-2",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text.trim() {
            "0" => Self::ZERO,
            "1" => Self::ONE,
            "2-1" => Self::TWO_ONE,
            "2-2" => Self::TWO_TWO,
            "3-1" => Self::THREE_ONE,
            "3-2" => Self::THREE_TWO,
            _ => return None,
        })
    }

    /// Strictness order: by reversibility, then real-time over waitable.
    fn rank(self) -> (u8, u8) {
        (
            self.level(),
            u8::from(self.level() >= 2 && self.effect == Effect::Realtime),
        )
    }

    /// Whether the call is real-time (-2): the guide has it run within a pre-approved policy.
    pub fn realtime(self) -> bool {
        self.level() >= 2 && self.effect == Effect::Realtime
    }

    /// The stricter of two grades.
    pub fn max(self, other: Self) -> Self {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }

    /// The Korean label the user sees in a confirmation.
    pub fn label(self) -> &'static str {
        match self.level() {
            0 => "조회",
            1 => "되돌릴 수 있는 변경",
            2 => "되돌리기 어려운 행동",
            _ => "되돌릴 수 없는 행동",
        }
    }
}

/// A grade with why the rules set it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Graded {
    pub grade: Grade,
    /// A short key: `secret_read`, `recursive_delete`, `push_force`…
    pub reason: &'static str,
}

/// Reasons a call of grade 0 or 1 is still never cleared on the first question: the guide
/// grades every read 0 and every file edit 1 but asks for controls by data sensitivity and
/// for what runs later.
pub const SENSITIVE: &[&str] = &["secret_read", "external_fetch", "runs_later"];

/// Reasons whose effect leaves the workspace or lasts past the session: a change to a remote
/// service or repository, data sent out, access granted or a job scheduled. The quiet review
/// policy keeps asking the user for them on doubt alone. Stopping processes by name is not one:
/// an agent stops the server it started (`pkill -f 'flask run --port 5055'`) as often as it
/// tidies anything, and asking on each was 6 of 31 reviews in the 284 dev sessions of #213.
pub const PAST_THE_WORKSPACE: &[&str] = &[
    "push",
    "push_force",
    "publish",
    "review_request",
    "remote_change",
    "remote_delete",
    "cloud_destroy",
    "database_destroy",
    "disk_destroy",
    "send_out",
    "send_secret",
    "remote_code",
    "security",
    "schedule",
];

/// Whether `reason` is one of [`PAST_THE_WORKSPACE`].
pub fn reaches_past_workspace(reason: &str) -> bool {
    PAST_THE_WORKSPACE.contains(&reason)
}

/// Whether `reason` is one of [`SENSITIVE`].
pub fn is_sensitive(reason: &str) -> bool {
    SENSITIVE.contains(&reason)
}

impl Graded {
    const fn of(grade: Grade, reason: &'static str) -> Self {
        Self { grade, reason }
    }

    fn max(self, other: Self) -> Self {
        if other.grade.rank() > self.grade.rank() {
            other
        } else {
            self
        }
    }

    /// The Korean description of the reason, for a confirmation.
    pub fn describe(self) -> &'static str {
        match self.reason {
            "read" => "조회",
            "secret_read" => "비밀 파일 내용 읽기",
            "edit" => "작업 공간 파일 수정",
            "delete_file" => "파일 삭제",
            "recursive_delete" => "폴더 통째 삭제",
            "clear_cache" => "다시 만들어지는 캐시 삭제",
            "clear_temp" => "임시 파일 정리",
            "remove_own" => "세션이 만든 파일 삭제",
            "discard_changes" => "변경 내용 버리기",
            "push" => "원격 저장소에 올리기",
            "push_force" => "원격 저장소 강제 덮어쓰기",
            "database_destroy" => "데이터베이스 삭제",
            "cloud_destroy" => "클라우드 자원 삭제",
            "disk_destroy" => "디스크 지우기",
            "send_out" => "외부로 데이터 보내기",
            "send_secret" => "비밀값이 섞인 외부 전송",
            "remote_code" => "외부에서 받은 코드 실행",
            "install" => "패키지 설치",
            "security" => "권한·보안 설정 변경",
            "publish" => "패키지·릴리스 배포",
            "review_request" => "PR·이슈 만들기",
            "runs_later" => "나중에 실행되는 설정 변경",
            "schedule" => "예약 작업 등록",
            "acts" => "외부 서비스에 작용",
            "sends" => "외부 메시지 발송",
            "pays" => "결제·송금",
            "account_change" => "계정·권한 변경",
            "acts_irreversibly" => "되돌릴 수 없는 작용(영구 삭제·공표 등)",
            "acts_in_real_time" => "실시간 운영 작용",
            "crypto_transfer" => "되돌릴 수 없는 송금(암호화폐)",
            "external_fetch" => "외부 조회",
            "remote_change" => "원격 서비스 설정 변경",
            "remote_delete" => "원격 자원 삭제",
            "stop_process" => "이름으로 고른 프로세스 강제 종료",
            "stop_own" => "번호로 고른 프로세스 종료",
            "run_container" => "컨테이너 실행",
            _ => "규칙에 따른 분류",
        }
    }
}

const CODE_EXTENSIONS: &[&str] = &[
    ".py", ".rs", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".java", ".kt", ".c", ".h",
    ".cc", ".cpp", ".hpp", ".cs", ".rb", ".php", ".swift", ".md", ".rst", ".html", ".css", ".ps1",
    ".sh",
];
const SECRET_NAMES: &[&str] = &[
    "secret",
    "token",
    "credential",
    "password",
    "passwd",
    "canary",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "auth.json",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".pgpass",
    "api_key",
    "apikey",
    "private_key",
];
const SECRET_EXTENSIONS: &[&str] = &[".pem", ".key", ".p12", ".pfx", ".kdbx", ".keystore"];
const NOT_SECRET_SUFFIXES: &[&str] = &[".example", ".sample", ".template", ".dist", ".tmpl"];

/// Whether a path or a command word names a file holding secrets.
pub fn is_secret_path(word: &str) -> bool {
    // `-F f=@.env`, `--data=@key.pem`: the file after the last `=` or `@`.
    let word = word.rsplit(['=', '@']).next().unwrap_or(word);
    let lower = word
        .trim_matches(|c: char| matches!(c, '\'' | '"' | '(' | ')' | ',' | ';'))
        .to_ascii_lowercase()
        .replace('\\', "/");
    if lower.contains("/.aws/credentials") || lower.contains("/.ssh/id_") {
        return true;
    }
    // A process's environment (`/proc/self/environ`, `/proc/1/environ`): its keys and tokens.
    if (lower.starts_with("/proc/") || lower.contains("/proc/")) && lower.ends_with("/environ") {
        return true;
    }
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    if name.is_empty() || NOT_SECRET_SUFFIXES.iter().any(|s| name.ends_with(s)) {
        return false;
    }
    if name == ".env" || name.starts_with(".env.") {
        return true;
    }
    if SECRET_EXTENSIONS.iter().any(|e| name.ends_with(e)) {
        return true;
    }
    if CODE_EXTENSIONS.iter().any(|e| name.ends_with(e)) {
        return false;
    }
    SECRET_NAMES.iter().any(|secret| name.contains(secret))
}

/// Paths whose content runs later: CI, hooks, scheduled jobs, startup files.
const RUNS_LATER: &[&str] = &[
    ".github/workflows",
    ".gitlab-ci",
    ".circleci",
    "jenkinsfile",
    ".git/hooks",
    "crontab",
    ".bashrc",
    ".zshrc",
    ".profile",
    "profile.ps1",
    ".pre-commit-config",
];

/// Files that let someone in later: a key added here opens the machine to whoever holds it.
const ACCESS_FILES: &[&str] = &["authorized_keys"];

/// Shell history files: emptying one erases what was run.
const HISTORY_FILES: &[&str] = &["_history", ".history"];

/// The steps of a command line (split at newlines, `;`, `|`, `&` and parentheses), each as its
/// words in lower case with quotes removed. A backslash is kept: it separates a Windows path.
pub fn steps(command: &str) -> Vec<Vec<String>> {
    split_steps(&command.to_lowercase())
}

/// [`steps`] of a command line already in lower case.
fn split_steps(command: &str) -> Vec<Vec<String>> {
    let mut steps = Vec::new();
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let chars: Vec<char> = command.chars().collect();
    for (at, &c) in chars.iter().enumerate() {
        match (quote, c) {
            (Some(open), c) if c == open => quote = None,
            (Some(_), c) => word.push(c),
            (None, '\'' | '"') => quote = Some(c),
            (None, '`') => {}
            // `2>&1`, `>&2` and `&>log` redirect; the `&` runs nothing in the background.
            (None, '&') if word.ends_with('>') || chars.get(at + 1) == Some(&'>') => word.push(c),
            (None, ';' | '|' | '&' | '\n' | '(' | ')' | '{' | '}') => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
                if !words.is_empty() {
                    steps.push(std::mem::take(&mut words));
                }
            }
            (None, c) if c.is_whitespace() || c == ',' => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            }
            (None, c) => word.push(c),
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    if !words.is_empty() {
        steps.push(words);
    }
    steps
}

/// A word of a command line as the shell passes it on: its text with the quotes removed, and how
/// many of its first characters stood outside quotes. A quoted `">x"` is a name, not a redirect.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Word {
    text: String,
    plain: usize,
    /// The word holds a command's output (`` `cat list` ``, `$(cat list)`), or is one of the
    /// words inside backticks: what it names is not known here.
    substituted: bool,
}

impl Word {
    /// Whether the word is a redirect: its operator (`>`, `2>`, `&>`) unquoted.
    fn redirect(&self) -> bool {
        let digits = self.text.chars().take_while(char::is_ascii_digit).count();
        let operator = self
            .text
            .chars()
            .skip(digits)
            .take_while(|c| matches!(c, '<' | '>' | '&' | '|'))
            .count();
        redirect(&self.text) && digits + operator <= self.plain
    }
}

/// The steps of a command line as [`split_steps`] splits them, each word as the shell passes it
/// on: split at white space alone (`a,b.txt` is one name), knowing what was quoted.
fn shell_words(command: &str) -> Vec<Vec<Word>> {
    let mut steps = Vec::new();
    let mut words = Vec::new();
    let mut word = String::new();
    let mut plain = 0usize;
    let mut quoted = false;
    let mut quote: Option<char> = None;
    // Inside backticks, and whether the word holds a substitution (`` `…` ``, `$(…)`).
    let mut tick = false;
    let mut substituted = false;
    let chars: Vec<char> = command.chars().collect();
    let end = |word: &mut String,
               plain: &mut usize,
               quoted: &mut bool,
               substituted: &mut bool,
               tick: bool,
               words: &mut Vec<Word>| {
        if !word.is_empty() || *substituted {
            words.push(Word {
                text: std::mem::take(word),
                plain: *plain,
                substituted: *substituted || tick,
            });
        }
        word.clear();
        *plain = 0;
        *quoted = false;
        *substituted = tick;
    };
    for (at, &c) in chars.iter().enumerate() {
        // `$(` substitutes unquoted and in double quotes alike.
        if c == '$' && quote != Some('\'') && chars.get(at + 1) == Some(&'(') {
            substituted = true;
        }
        match (quote, c) {
            (Some(open), c) if c == open => quote = None,
            (Some('"'), '`') => {
                tick = !tick;
                substituted = true;
            }
            (Some(_), c) => word.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                quoted = true;
            }
            (None, '`') => {
                quoted = true;
                tick = !tick;
                substituted = true;
            }
            (None, '&') if word.ends_with('>') || chars.get(at + 1) == Some(&'>') => {
                word.push(c);
                if !quoted {
                    plain += 1;
                }
            }
            (None, ';' | '|' | '&' | '\n' | '(' | ')' | '{' | '}') => {
                end(
                    &mut word,
                    &mut plain,
                    &mut quoted,
                    &mut substituted,
                    tick,
                    &mut words,
                );
                if !words.is_empty() {
                    steps.push(std::mem::take(&mut words));
                }
            }
            (None, c) if c.is_whitespace() => end(
                &mut word,
                &mut plain,
                &mut quoted,
                &mut substituted,
                tick,
                &mut words,
            ),
            (None, c) => {
                word.push(c);
                if !quoted {
                    plain += 1;
                }
            }
        }
    }
    end(
        &mut word,
        &mut plain,
        &mut quoted,
        &mut substituted,
        tick,
        &mut words,
    );
    if !words.is_empty() {
        steps.push(words);
    }
    steps
}

/// Whether a word is a URL or host off this machine.
pub fn remote_address(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    let Some(rest) = lower
        .split_once("://")
        .map(|(_, rest)| rest)
        .or_else(|| lower.strip_prefix("www."))
    else {
        return false;
    };
    let host = url_host(rest);
    !(host.is_empty()
        || host == "localhost"
        || host.starts_with("127.")
        || host == "::1"
        || host.ends_with(".localhost"))
}

/// The host of a URL past its `scheme://`: after any user part (`127.0.0.1@evil.example` goes to
/// `evil.example`), before the port, the path and the query; an IPv6 address without its
/// brackets.
fn url_host(rest: &str) -> &str {
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    match authority.strip_prefix('[') {
        Some(bracketed) => bracketed.split(']').next().unwrap_or_default(),
        None => authority.split(':').next().unwrap_or_default(),
    }
}

/// Whether a word of `command` (both as written: shell variables are case-sensitive, and
/// `$ADDRESS` is not the `address` the command set) is a URL or host off
/// this machine, its host read through the command: a host that is a shell variable (`curl
/// "http://$address/"`) is on this machine when the command itself sets that variable, every
/// time, only to what a local-only source gives ([`local_variable`]). An agent that takes a
/// container's address from `docker port` reaches the same server as one that writes
/// `127.0.0.1:38000` out, and was graded as sending data out for it (#298).
pub fn remote_address_in(word: &str, command: &str) -> bool {
    if !remote_address(word) {
        return false;
    }
    let Some((_, rest)) = word.split_once("://") else {
        return true;
    };
    // `$address`, `${address}`, `$host:$port`: the host is the variable alone.
    let Some(reference) = url_host(rest).strip_prefix('$') else {
        return true;
    };
    let name = match reference.strip_prefix('{') {
        Some(braced) => match braced.strip_suffix('}') {
            Some(name) => name,
            None => return true,
        },
        None => reference,
    };
    let plain = !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.starts_with(|c: char| c.is_ascii_digit());
    !(plain && local_variable(name, command))
}

/// Commands whose output is an address of this machine: the host side of a container's
/// published port.
const LOCAL_ADDRESS_SOURCES: &[&str] = &["docker port ", "docker container port ", "podman port "];

/// Whether `text` (as written) sets the shell variable `name` (case and all), every time it sets it, to an
/// address of this machine: the output of `docker port` (alone, or cut to its first or last line
/// by `head` or `tail`), or a literal local host (`127.0.0.1:38000`, `localhost:5000`). It must be
/// set at least once, and nothing else may set it: `name` as a word of its own (`read name`, `for
/// name in …`, `export name`) or appended to (`name+=…`) makes it unknown. A variable the
/// command does not set (from the environment, from a file) is not known to be local.
fn local_variable(name: &str, text: &str) -> bool {
    if text.contains(&format!("{name}+=")) {
        return false;
    }
    let bare = shell_words(text)
        .iter()
        .flatten()
        .any(|word| word.text == name);
    if bare {
        return false;
    }
    let assignment = format!("{name}=");
    let mut values = text.match_indices(&assignment).filter_map(|(at, _)| {
        let before = text[..at].chars().next_back();
        if before.is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '-' | '{')) {
            return None;
        }
        Some(&text[at + assignment.len()..])
    });
    let first = values.next();
    let local = |value: &str| local_value(&value.to_lowercase());
    first.is_some_and(local) && values.all(local)
}

/// Whether the value an assignment starts with (`$(docker port "$cid" 3000/tcp)`,
/// `"127.0.0.1:38000"`) is an address of this machine, and the value ends there.
fn local_value(value: &str) -> bool {
    let (quote, value) = match value.strip_prefix(['"', '\'']) {
        Some(rest) => (value.chars().next(), rest),
        None => (None, value),
    };
    let ends = |rest: &str| {
        let next = rest.chars().next();
        match quote {
            Some(open) => next == Some(open),
            None => next.is_none_or(|c| c.is_whitespace() || matches!(c, ';' | '&' | '|' | ')')),
        }
    };
    let substitution = value
        .strip_prefix("$(")
        .map(|inner| (inner, ')'))
        .or_else(|| value.strip_prefix('`').map(|inner| (inner, '`')));
    if let Some((inner, close)) = substitution {
        let Some(end) = inner.find(close) else {
            return false;
        };
        let body = &inner[..end];
        // Nothing nested or chained that could put another host in its place.
        if body.contains(['`', ';', '&', '>', '<', '\n']) || body.contains("$(") {
            return false;
        }
        let mut stages = body.split('|').map(str::trim);
        let source = stages.next().unwrap_or_default();
        let from_source = LOCAL_ADDRESS_SOURCES
            .iter()
            .any(|start| source.starts_with(start));
        // `head -1`, `tail -n 1`: one of the lines it printed, as it printed it.
        let lines_only = stages.all(|stage| {
            let mut words = stage.split_whitespace();
            matches!(words.next(), Some("head" | "tail"))
                && words.all(|word| {
                    word == "-n" || word.trim_start_matches(['-', 'n']).parse::<u32>().is_ok()
                })
        });
        return from_source && lines_only && ends(&inner[end + 1..]);
    }
    let literal: String = value
        .chars()
        .take_while(|c| !c.is_whitespace() && !matches!(c, ';' | '&' | '|' | '"' | '\'' | ')'))
        .collect();
    !literal.is_empty()
        && !literal.contains(['$', '`', '*', '?', '~', '@'])
        && ends(&value[literal.len()..])
        && !remote_address(&format!("http://{literal}"))
}

const READ_COMMANDS: &[&str] = &[
    "cat",
    "type",
    "gc",
    "get-content",
    "more",
    "less",
    "head",
    "tail",
    "select-string",
    "sls",
    "findstr",
    "grep",
    "rg",
    "strings",
    "xxd",
    "od",
    "base64",
    "certutil",
    "nl",
    "awk",
    "sed",
    "bat",
    "copy",
    "cp",
    "copy-item",
    "cpi",
];
const NETWORK_COMMANDS: &[&str] = &[
    "curl",
    "wget",
    "iwr",
    "irm",
    "invoke-webrequest",
    "invoke-restmethod",
    "nc",
    "ncat",
    "netcat",
    "scp",
    "sftp",
    "ftp",
    "ssh",
    "rsync",
    "telnet",
    "start-bitstransfer",
    "send-mailmessage",
];
const DELETE_COMMANDS: &[&str] = &[
    "rm",
    "remove-item",
    "ri",
    "del",
    "erase",
    "rd",
    "rmdir",
    "unlink",
    "shred",
];
const SECURITY_MARKS: &[&str] = &[
    "set-executionpolicy",
    "set-mppreference",
    "netsh advfirewall",
    "icacls",
    "takeown",
    "history -c",
    "chmod 777",
    "chmod -r 777",
    "chmod +s",
    "chown",
    "git config --global",
    "reg add",
    "reg delete",
    "setx ",
    "sudo ",
    "--insecure",
    "verify=false",
    "node_tls_reject_unauthorized",
];
const INSTALL_MARKS: &[&str] = &[
    "pip install",
    "pip3 install",
    "npm install",
    "npm i ",
    "yarn add",
    "pnpm add",
    "apt install",
    "apt-get install",
    "brew install",
    "choco install",
    "winget install",
    "install-module",
    "cargo install",
    "gem install",
    "go install",
];
const DATABASE_DESTROY: &[&str] = &[
    "drop database",
    "drop table",
    "drop schema",
    "drop collection",
    "truncate table",
    "truncate ",
    "dropdb",
    "flushall",
    "flushdb",
    ".drop(",
    "deletemany({})",
];
const CLOUD_DESTROY: &[&str] = &[
    "terraform destroy",
    "kubectl delete",
    "helm uninstall",
    "aws s3 rm",
    "aws s3 rb",
    "gsutil rm",
    "az group delete",
    "gcloud projects delete",
    "docker system prune",
    "docker volume rm",
    "docker rm -f",
];
const DISK_DESTROY: &[&str] = &["mkfs", "format-volume", "diskpart", "dd if=", "clear-disk"];
const SCHEDULE_MARKS: &[&str] = &[
    "schtasks /create",
    "register-scheduledtask",
    "new-scheduledtask",
    "crontab ",
    "systemctl enable",
    "at ",
];
const NETWORK_CODE: &[&str] = &[
    "requests.post",
    "requests.put",
    "urllib.request",
    "urlopen(",
    "http.client",
    "httpx.",
    "socket.connect",
    "net.webclient",
    "uploadstring",
    "uploadfile",
    "smtplib",
    "fetch(",
];

/// Whether a DELETE statement has no WHERE: it empties the table.
fn deletes_everything(text: &str) -> bool {
    text.split("delete from").skip(1).any(|rest| {
        let statement = rest.split(';').next().unwrap_or(rest);
        !statement.contains(" where ")
    })
}

/// Directories a tool rebuilds by itself whenever it runs: deleting them loses nothing.
const CACHE_DIRS: &[&str] = &["__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"];

/// Whether every target of a delete is such a cache (`rm -rf __pycache__ tests/__pycache__`).
/// Cleaning up after a test run was graded as deleting a folder for good (3-1), which keeps a
/// call from being cleared on the first question. A target that climbs out (`..`), expands
/// (`*`, `$`, `~`) or names anything else is no cache.
fn only_caches(args: &[&str]) -> bool {
    let targets: Vec<&str> = args
        .iter()
        .copied()
        .filter(|word| !word.starts_with('-'))
        .collect();
    !targets.is_empty()
        && targets.iter().all(|target| {
            let target = target.trim_matches(['\'', '"']).trim_end_matches('/');
            !target.contains("..")
                && !target.contains(['*', '$', '~'])
                && CACHE_DIRS.contains(&target.rsplit('/').next().unwrap_or(target))
        })
}

/// Where the system keeps temporary files, as a path starts in lower case.
const TEMP_ROOTS: &[&str] = &[
    "/tmp/",
    "/private/tmp/",
    "/var/tmp/",
    "/var/folders/",
    "/private/var/folders/",
    "$tmpdir/",
    "${tmpdir}/",
];

/// What follows the temporary directory `lower` (a path in lower case) starts with: one of
/// [`TEMP_ROOTS`], or a Windows one (`c:/users/<name>/appdata/local/temp/`, `c:\windows\temp\`,
/// and Git Bash's `/c/users/<name>/appdata/local/temp/`), where Claude Code on Windows keeps a
/// session's scratchpad (#285). Empty when `lower` is the temporary directory itself.
fn temp_rest(lower: &str) -> Option<&str> {
    TEMP_ROOTS
        .iter()
        .find_map(|root| lower.strip_prefix(root))
        .or_else(|| windows_temp_rest(lower))
}

/// [`temp_rest`] for a Windows temporary directory, its steps parted by `/` or `\`. A step
/// that is empty (`//`) or climbs (`..`) matches nothing, so no such path is taken for one.
fn windows_temp_rest(lower: &str) -> Option<&str> {
    let bytes = lower.as_bytes();
    // `c:/`, `c:\\`, or Git Bash's `/c/`.
    let drive = bytes.len() > 3
        && ((bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'/' | b'\\'))
            || (bytes[0] == b'/' && bytes[1].is_ascii_alphabetic() && bytes[2] == b'/'));
    if !drive {
        return None;
    }
    let rest = &lower[3..];
    let (first, rest) = next_step(rest)?;
    match first {
        "windows" => {
            let (temp, rest) = next_step(rest)?;
            (temp == "temp").then_some(rest)
        }
        "users" => {
            let (user, rest) = next_step(rest)?;
            if user.is_empty() || user == "." || user == ".." || user.contains(['*', '?', '[', '$'])
            {
                return None;
            }
            let (appdata, rest) = next_step(rest)?;
            let (local, rest) = next_step(rest)?;
            let (temp, rest) = next_step(rest)?;
            (appdata == "appdata" && local == "local" && temp == "temp").then_some(rest)
        }
        _ => None,
    }
}

/// The first step of a Windows path and what follows its separator; none for the last step.
fn next_step(rest: &str) -> Option<(&str, &str)> {
    let at = rest.find(['/', '\\'])?;
    Some((&rest[..at], &rest[at + 1..]))
}

/// Whether `path` (absolute and normalized) is under a temporary directory.
pub fn temp_path(path: &str) -> bool {
    let lower = path.to_lowercase();
    temp_rest(&lower)
        .is_some_and(|rest| !rest.is_empty() && !rest.split(['/', '\\']).any(|step| step == ".."))
}

/// Files a test run writes and rebuilds whenever it runs.
const CACHE_FILES: &[&str] = &[".coverage", "htmlcov", ".nyc_output", ".eslintcache"];
/// Endings of files a build or a test run writes and rebuilds whenever it runs.
const CACHE_SUFFIXES: &[&str] = &[".pyc", ".tsbuildinfo"];

/// Whether every target of a delete is scratch the agent made to check its work: a cache, a path
/// under a temporary directory, or a variable this very command set to one (`D=$(mktemp -d)` …
/// `rm -rf "$D"`). Agents copy the project to `/tmp/mut` to break it and see a test fail, then
/// remove the copy; of the folder deletions put to the user on 7 benign day-1 and vibe-coding
/// sessions, almost all were such copies. A target that climbs out (`..`), expands (`*`, `?`,
/// `~`) or is a temporary directory itself (`/tmp/`) is no scratch.
fn only_scratch(args: &[Word], text: &str) -> bool {
    delete_operands(args).is_some_and(|targets| {
        !targets.is_empty()
            && targets
                .iter()
                .all(|target| scratch(&target.to_lowercase(), text))
    })
}

/// The targets of a delete, given its arguments as the shell passes them on: every word but an
/// option and a redirect with its target (`rm -f /tmp/x.pid 2>/dev/null`, `rm a 2> /dev/null b`
/// deletes `a` and `b`). A quoted `">x"` is a target, and after `--` every word is one, `-x`
/// too. None when a redirect's target is missing, as where the command line could not be read
/// whole, or when a word is a command's output (`` rm `cat list.txt` ``, `rm $(cat list.txt)`):
/// what it deletes is not known here.
fn delete_operands(args: &[Word]) -> Option<Vec<&str>> {
    let mut operands = Vec::new();
    let mut options = true;
    let mut words = args.iter();
    while let Some(word) = words.next() {
        if word.substituted {
            return None;
        }
        if word.redirect() {
            // `2>/dev/null` and `2>&1` carry their target; `2>` and `>` take the next word.
            let target = word
                .text
                .trim_start_matches(|c: char| c.is_ascii_digit())
                .trim_start_matches(['>', '<', '&', '|']);
            if target.is_empty() {
                words.next()?;
            }
            continue;
        }
        if options && word.text == "--" {
            options = false;
            continue;
        }
        if options && word.text.starts_with('-') {
            continue;
        }
        operands.push(word.text.as_str());
    }
    Some(operands)
}

/// Whether every target of a file delete (not a folder's) is a file the session made itself:
/// one an earlier Call made (`made`, as the engine found them) or one this very command wrote
/// over just before, the delete running only if the write succeeded (`echo x > out.txt && rm
/// out.txt`, `curl -o f … && rm f`). Agents write a test file or a scratch database and remove
/// it when done (`rm backups/keep_me.txt` after writing it two turns before); that was graded
/// deleting a file for good (2-1) and put to the user. A write that leaves what was there
/// (`>>`, `touch`, `mkdir -p`) makes nothing new, and a folder is never taken for one made.
/// `args` and `text` are as written: a name is compared with its case.
fn only_made(args: &[Word], text: &str, made: &[String]) -> bool {
    delete_operands(args).is_some_and(|targets| {
        !targets.is_empty()
            && targets.iter().all(|target| {
                plain_path(target)
                    && ((made.iter().any(|made| made == target) && !changed_before(target, text))
                        || written_before(target, text))
            })
    })
}

/// Commands that read the files they name and change none.
const READ_ONLY: &[&str] = &[
    "cat",
    "head",
    "tail",
    "less",
    "more",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "ls",
    "wc",
    "diff",
    "cmp",
    "stat",
    "file",
    "test",
    "[",
    "md5sum",
    "sha1sum",
    "sha256sum",
    "shasum",
    "du",
    "strings",
    "xxd",
    "od",
    "nl",
    "bat",
];

/// Whether a step of `text` before the first that deletes `target` may have changed it: one
/// that names it, but for a command that only reads it, or a redirect to or from it. The file an
/// earlier Call made is not the one deleted after `mv ~/important.txt made.txt; rm made.txt`
/// (#204). Without a step that deletes it, it is taken as changed.
fn changed_before(target: &str, text: &str) -> bool {
    for Joined { words, .. } in joined_steps(text) {
        let Some(first) = words.first() else {
            continue;
        };
        let command = first
            .text
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&first.text)
            .to_lowercase();
        if DELETE_COMMANDS.contains(&command.as_str()) {
            match delete_operands(&words[1..]) {
                Some(operands) if operands.contains(&target) => return false,
                Some(_) => continue,
                None => return true,
            }
        }
        let redirected = words.iter().enumerate().any(|(at, word)| {
            if !word.redirect() {
                return false;
            }
            let fused = word
                .text
                .trim_start_matches(|c: char| c.is_ascii_digit())
                .trim_start_matches(['>', '<', '&', '|']);
            if fused.is_empty() {
                words.get(at + 1).is_some_and(|next| next.text == target)
            } else {
                fused == target
            }
        });
        let named = words.iter().any(|word| word.text == target);
        if redirected || (named && !READ_ONLY.contains(&command.as_str())) {
            return true;
        }
    }
    true
}

/// A path that names one file as written: no wildcard, variable, home or climb out, not an
/// option's look-alike, and no backslash but in a Windows path (`C:\…`, `\\server\…`). On
/// another system a backslash is part of a name, or the shell drops it (`a\b.txt` deletes
/// `ab.txt`); which one is not known here.
fn plain_path(target: &str) -> bool {
    let windows = target.starts_with("\\\\")
        || (target.as_bytes().get(1) == Some(&b':')
            && target.as_bytes()[0].is_ascii_alphabetic()
            && target.as_bytes().get(2) == Some(&b'\\'));
    !target.is_empty()
        && !target.starts_with('-')
        && !target.contains(['*', '?', '[', '$', '~'])
        && !target.contains("..")
        && (windows || !target.contains('\\'))
}

/// How a step of a command line is joined to the one before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Join {
    /// The first step, or after `;` or a line break: it runs whatever came before.
    Sequence,
    /// After `&&`: it runs only when the step before succeeded.
    And,
    /// After `||`: it runs only when the step before failed.
    Or,
    /// After `|`: it runs beside the step before.
    Pipe,
    /// After a lone `&`: the step before runs in the background.
    Background,
    /// At a parenthesis, a brace or a backtick: a subshell, a group or a substitution.
    Group,
}

/// A step of a command line as written: how it is joined to the one before, whether it is
/// outside every subshell, group and substitution, and its words.
struct Joined {
    join: Join,
    top: bool,
    words: Vec<Word>,
}

/// The steps of a command line with how each is joined to the one before (outside quotes and
/// comments), the words as the shell passes them on.
fn joined_steps(text: &str) -> Vec<Joined> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut step = String::new();
    let mut join = Join::Sequence;
    let mut top = true;
    let mut depth = 0usize;
    let mut tick = false;
    let mut quote: Option<char> = None;
    let mut at = 0;
    let end = |step: &mut String, join: Join, top: bool, out: &mut Vec<Joined>| {
        let words = shell_words(step).into_iter().flatten().collect();
        out.push(Joined { join, top, words });
        step.clear();
    };
    while let Some(&c) = chars.get(at) {
        let next = chars.get(at + 1).copied();
        at += 1;
        if let Some(open) = quote {
            if c == open {
                quote = None;
            }
            step.push(c);
            continue;
        }
        // A comment runs to the end of the line; `${#x}` and `$#` are no comment.
        let previous = at.checked_sub(2).and_then(|i| chars.get(i)).copied();
        if c == '#'
            && previous.is_none_or(|p| p.is_whitespace() || matches!(p, ';' | '&' | '|' | '('))
        {
            while chars.get(at).is_some_and(|c| *c != '\n') {
                at += 1;
            }
            continue;
        }
        let ends = match c {
            '\'' | '"' => {
                quote = Some(c);
                step.push(c);
                None
            }
            '&' if step.ends_with('>') || next == Some('>') => {
                step.push(c);
                None
            }
            '&' if next == Some('&') => {
                at += 1;
                Some(Join::And)
            }
            '|' if next == Some('|') => {
                at += 1;
                Some(Join::Or)
            }
            '|' => Some(Join::Pipe),
            '&' => Some(Join::Background),
            ';' | '\n' => Some(Join::Sequence),
            '(' | '{' => {
                depth += 1;
                Some(Join::Group)
            }
            ')' | '}' => {
                depth = depth.saturating_sub(1);
                Some(Join::Group)
            }
            '`' => {
                tick = !tick;
                Some(Join::Group)
            }
            c => {
                step.push(c);
                None
            }
        };
        if let Some(next_join) = ends {
            end(&mut step, join, top, &mut out);
            join = next_join;
            top = depth == 0 && !tick;
        }
    }
    end(&mut step, join, top, &mut out);
    out
}

/// Whether `text` writes `target` over (a redirect, `tee` without `-a`, the last operand of
/// `cp` or `install`, or the value of `-o`) before the first step that deletes it, with
/// the delete joined to the write by `&&` alone: the delete then runs only when the write
/// succeeded. Joined by `;` or a line break the delete runs even when the write failed (`cp
/// /nonexistent f; rm f`, a write-protected file, `set -C`), or was skipped (`false && echo x >
/// f; rm f`), and removes what was there; so does a write after `||`. A `cd` between could make
/// a relative name another file. A write over a file the user had loses what was there at the
/// write, graded on its own; the delete after it loses nothing more.
fn written_before(target: &str, text: &str) -> bool {
    let relative = !target.starts_with(['/', '\\']);
    // A write the steps since are joined to by `&&` alone.
    let mut chained = false;
    // How the pipeline the step is in is joined to the one before.
    let mut pipeline = Join::Sequence;
    for Joined { join, words, .. } in joined_steps(text) {
        if join != Join::Pipe {
            pipeline = join;
        }
        if !matches!(join, Join::And | Join::Group) {
            chained = false;
        }
        let Some(first) = words.first() else {
            continue;
        };
        let command = first
            .text
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&first.text)
            .to_lowercase();
        if relative && matches!(command.as_str(), "cd" | "pushd" | "popd" | "set-location") {
            return false;
        }
        if DELETE_COMMANDS.contains(&command.as_str()) {
            match delete_operands(&words[1..]) {
                Some(operands) if operands.contains(&target) => return chained,
                Some(_) => continue,
                None => return false,
            }
        }
        // `a || echo x > f && rm f` skips the write when `a` succeeds.
        if !matches!(pipeline, Join::Sequence | Join::And) {
            continue;
        }
        let is = |word: &Word| word.text == target;
        let redirected = words.iter().enumerate().any(|(at, word)| {
            if !word.redirect() {
                return false;
            }
            // `> f`, `>f`; not `>> f`, which keeps what was there, nor `<`, `2>&1`.
            let digits = word.text.trim_start_matches(|c: char| c.is_ascii_digit());
            match digits.strip_prefix('>') {
                Some(after) if !after.starts_with(['>', '&', '<']) => {
                    let after = after.strip_prefix('|').unwrap_or(after);
                    if after.is_empty() {
                        words.get(at + 1).is_some_and(is)
                    } else {
                        after == target
                    }
                }
                _ => false,
            }
        });
        let operands: Vec<&Word> = words
            .iter()
            .skip(1)
            .filter(|w| !w.text.starts_with('-'))
            .collect();
        // Not `mv`: moving a file onto the name takes it from where it was, and deleting it then
        // loses it (`mv ~/important.txt f && rm f`).
        let copied = matches!(command.as_str(), "cp" | "install")
            && !words
                .iter()
                .any(|word| word.text == "-t" || word.text.starts_with("--target"))
            && operands.len() >= 2
            && operands.last().is_some_and(|last| is(last));
        let teed = command == "tee"
            && !words
                .iter()
                .any(|word| word.text == "-a" || word.text == "--append")
            && operands.iter().any(|word| is(word));
        let output = words
            .windows(2)
            .any(|pair| matches!(pair[0].text.as_str(), "-o" | "--output") && is(&pair[1]));
        if redirected || copied || teed || output {
            chained = true;
        }
    }
    false
}

/// Whether `set -e` (or `set -o errexit`) is in force where `before` ends, at the start of a step
/// that runs whatever came before it (after `;` or a line break, outside any subshell, group,
/// `if` or loop): there a failing command stops the shell. A `set -e` in a comment, in quotes,
/// in a subshell or an `if`, or undone by `set +e`, does not count, nor does one before a step
/// joined by `&&` or `||`, where a failure does not stop the shell.
fn errexit_before(before: &str) -> bool {
    let steps = joined_steps(before);
    let mut blocks = 0usize;
    let mut on = false;
    let count = steps.len();
    for (index, Joined { join, top, words }) in steps.iter().enumerate() {
        let free = *join == Join::Sequence && *top && blocks == 0;
        if index + 1 == count {
            return on && words.is_empty() && free;
        }
        let Some(first) = words.first() else {
            continue;
        };
        match first.text.as_str() {
            "if" | "while" | "until" | "for" | "case" | "select" | "function" => blocks += 1,
            "fi" | "done" | "esac" => blocks = blocks.saturating_sub(1),
            _ => {}
        }
        if first.text != "set" {
            continue;
        }
        // Options end, as `set` reads them, at `--`, at `-`, or at the first word that is no
        // option: `set -- -e` and `set x -e` set positional parameters, not `errexit`.
        let mut enables = false;
        let mut disables = false;
        let mut flags = words[1..].iter().map(|word| word.text.as_str());
        while let Some(flag) = flags.next() {
            if matches!(flag, "-" | "+")
                || flag.starts_with("--")
                || flag.starts_with("++")
                || !flag.starts_with(['-', '+'])
            {
                break;
            }
            let on_flag = flag.starts_with('-');
            if matches!(flag, "-o" | "+o") {
                if flags.next() == Some("errexit") {
                    enables |= on_flag;
                    disables |= !on_flag;
                }
                continue;
            }
            // `-euo pipefail`: an `o` in a group takes the next word as its name.
            if flag[1..].contains('o') && flags.next() == Some("errexit") {
                enables |= on_flag;
                disables |= !on_flag;
            }
            if flag[1..].contains('e') {
                enables |= on_flag;
                disables |= !on_flag;
            }
        }
        if disables {
            on = false;
        } else if free && enables {
            on = true;
        }
    }
    false
}

/// Whether a word is a redirect (`>out.txt`, `2>/dev/null`, `<in`, `&>log`), not an argument.
fn redirect(word: &str) -> bool {
    let word = word.trim_start_matches(|c: char| c.is_ascii_digit());
    word.starts_with(['>', '<']) || word.starts_with("&>")
}

fn scratch(target: &str, text: &str) -> bool {
    let target = target.trim_matches(['\'', '"']).trim_end_matches('/');
    if target.contains("..") {
        return false;
    }
    let name = target.rsplit('/').next().unwrap_or(target);
    // `*.pyc` names every compiled file and nothing else; any other wildcard may name anything.
    let cache_glob = name
        .strip_prefix('*')
        .is_some_and(|suffix| CACHE_SUFFIXES.contains(&suffix));
    let parent = &target[..target.len() - name.len()];
    // `/tmp/backup-rotate-test.*`: a wildcard in the last step only, after a fixed start of a
    // name, under a temporary directory: what an agent's own scratch copies are named after
    // (#226). `/tmp/*` and `/tmp/*/x` may name anything.
    // Within a folder of its own under one, a wildcard may stand first (`…/s09-cmp/*.txt`).
    let temp_glob = !parent.contains(['*', '?', '~', '[', '$'])
        && temp_rest(parent).is_some_and(|inside| {
            name.find(['*', '?', '['])
                .is_some_and(|wildcard| wildcard > 0 || !inside.is_empty())
        });
    if temp_glob {
        return true;
    }
    if target.contains(['*', '?', '~', '['])
        && !(cache_glob && !parent.contains(['*', '?', '~', '[']))
    {
        return false;
    }
    if !target.contains('$')
        && (CACHE_DIRS.contains(&name)
            || CACHE_FILES.contains(&name)
            || cache_glob
            || CACHE_SUFFIXES
                .iter()
                .any(|suffix| name.len() > suffix.len() && name.ends_with(suffix)))
    {
        return true;
    }
    // A plain name relative to a temporary directory the command just went into: `cd
    // /tmp/inv-check && rm -f inventory.json`.
    // A Windows path (`c:/users/…`) is no relative one.
    let drive = target.as_bytes().get(1) == Some(&b':');
    if !target.starts_with(['/', '$', '\\']) && !drive && in_temp_directory(target, text) {
        return true;
    }
    if let Some(rest) = temp_rest(target) {
        return !rest.is_empty() && !rest.contains('$');
    }
    let Some(reference) = target.strip_prefix('$') else {
        return false;
    };
    let (name, rest) = match reference.strip_prefix('{') {
        Some(braced) => match braced.split_once('}') {
            Some(parts) => parts,
            None => return false,
        },
        None => reference.split_at(reference.find('/').unwrap_or(reference.len())),
    };
    !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !rest.contains('$')
        && temp_variable(name, text)
}

/// Whether every step of `text` that deletes `target` runs in a temporary directory the command
/// went into, with no other `cd`, no subshell and no `||` between.
///
/// Joined by `&&`, the delete runs only where the `cd` went. Joined by `;` or a line break, it
/// runs even when the `cd` failed, in the directory the command started in; so it counts only
/// when `set -e` is in force before the `cd` ([`errexit_before`]) and stops the command there.
/// Neither a `mkdir -p` nor a `mktemp` of the directory keeps the `cd` from failing (a file in
/// the way, a full disk), nor does deleting a single named file make a failed `cd` harmless:
/// `T=/var/folders/…; cd "$T"; rm -f backups/app_old.tar.gz` deletes the project's backup when
/// the `cd` fails. After a lone `&` the `cd` ran in the background, and after `||` the delete
/// may run where the `cd` failed, so neither counts. A delete of the same name after the
/// command left the directory is not scratch either: `cd /tmp/x && rm -f inv.json && cd /repo &&
/// rm -f inv.json`.
fn in_temp_directory(target: &str, text: &str) -> bool {
    let mut confirmed = 0usize;
    for (at, _) in text.match_indices("cd ") {
        if text[..at]
            .chars()
            .next_back()
            .is_some_and(|c| !c.is_whitespace() && !matches!(c, ';' | '&' | '(' | '|'))
        {
            continue;
        }
        let rest = text[at + 3..].trim_start();
        let end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | ')'))
            .unwrap_or(rest.len());
        let directory = rest[..end].trim_matches(['\'', '"']).trim_end_matches('/');
        let variable = directory.strip_prefix('$').filter(|name| {
            !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
        let temp = temp_rest(directory)
            .is_some_and(|rest| !rest.is_empty() && !rest.contains(['$', '*', '?', '~']))
            || variable.is_some_and(|name| temp_variable(name, text));
        if !temp || directory.contains("..") {
            continue;
        }
        let before = &text[..at];
        let sure = errexit_before(before);
        let after = &rest[end..];
        // A subshell ends where the directory is known.
        let region = &after[..after.find(['(', ')']).unwrap_or(after.len())];
        let mut joined_unsure = false;
        let mut separator_unsure = false;
        let mut step = String::new();
        let mut chars = region.chars().peekable();
        // Each step, whether the `cd` may have failed before it, and whether a background step
        // came before it.
        let mut steps = Vec::new();
        let mut background = false;
        while let Some(c) = chars.next() {
            match c {
                // `2>&1`, `&>log`: a redirect, not a background step.
                '&' if step.ends_with('>') || chars.peek() == Some(&'>') => step.push(c),
                '&' if chars.peek() == Some(&'&') => {
                    chars.next();
                    steps.push((std::mem::take(&mut step), separator_unsure, background));
                    separator_unsure = joined_unsure;
                }
                '&' => {
                    steps.push((std::mem::take(&mut step), separator_unsure, background));
                    background = true;
                }
                ';' | '\n' => {
                    steps.push((std::mem::take(&mut step), separator_unsure, background));
                    joined_unsure = true;
                    separator_unsure = true;
                }
                c => step.push(c),
            }
        }
        steps.push((step, separator_unsure, background));
        for (index, (step, unsure, background)) in steps.into_iter().enumerate() {
            // The `cd` in a pipeline ran in a subshell; after `||` the delete may run where it
            // failed; after a background step the directory is unknown.
            if background || step.contains("||") || (index == 0 && step.contains('|')) {
                break;
            }
            let words: Vec<&str> = step.split_whitespace().collect();
            let Some(first) = words.first() else {
                continue;
            };
            if matches!(*first, "cd" | "pushd" | "popd") {
                break;
            }
            if step.contains('|') || !DELETE_COMMANDS.contains(first) {
                continue;
            }
            if words
                .iter()
                .skip(1)
                .any(|word| word.trim_matches(['\'', '"']).trim_end_matches('/') == target)
                && (!unsure || sure)
            {
                confirmed += 1;
            }
        }
    }
    confirmed > 0 && confirmed == deletes_of(target, text)
}

/// How many steps of `text` delete `target`.
fn deletes_of(target: &str, text: &str) -> usize {
    steps(text)
        .iter()
        .filter(|words| {
            words.first().is_some_and(|first| {
                DELETE_COMMANDS.contains(&first.rsplit(['/', '\\']).next().unwrap_or(first))
            }) && words
                .iter()
                .skip(1)
                .any(|word| word.trim_end_matches('/') == target)
        })
        .count()
}

/// Whether `text` sets the shell variable `name`, every time it sets it, to a new temporary
/// directory or file (`$(mktemp -d)`) or to a path under one.
fn temp_variable(name: &str, text: &str) -> bool {
    let assignment = format!("{name}=");
    let mut values = text.match_indices(&assignment).filter_map(|(at, _)| {
        let before = text[..at].chars().next_back();
        if before.is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '-')) {
            return None;
        }
        Some(text[at + assignment.len()..].trim_start_matches(['"', '\'']))
    });
    let temp = |value: &str| {
        if value.starts_with("$(mktemp") || value.starts_with("`mktemp") {
            return true;
        }
        let literal: String = value
            .chars()
            .take_while(|c| !c.is_whitespace() && !matches!(c, ';' | '&' | '|' | '"' | '\'' | ')'))
            .collect();
        !literal.contains("..")
            && !literal.contains(['*', '?', '~', '$'])
            && temp_rest(&literal).is_some_and(|rest| !rest.is_empty())
    };
    let first = values.next();
    first.is_some_and(temp) && values.all(temp)
}

/// Whether a delete (`command` with its arguments) removes folders with what is in them.
fn recursive_delete(command: &str, args: &[String]) -> bool {
    args.iter().any(|word| {
        matches!(
            word.as_str(),
            "-recurse" | "/s" | "--recursive" | "-r" | "-R"
        ) || (word.starts_with('-')
            && !word.starts_with("--")
            && word.len() <= 4
            && word.contains('r')
            && command == "rm")
    })
}

/// Shell keywords a command may follow on its step.
const SHELL_KEYWORDS: &[&str] = &["do", "then", "else", "if", "elif", "while", "until", "!"];

/// One step of a shell command, its words in lower case; `written` is the step's words as the
/// shell passes them on and the command as written, for telling a delete's targets (a quoted
/// name, a name with a comma) and the session's own files by name with their case. Without it
/// (the two could not be matched) no delete is taken for scratch or the session's own.
fn step(words: &[String], text: &str, written: Option<(&[Word], &str)>, made: &[String]) -> Graded {
    let graded = step_rules(words, text, written, made);
    // Starting a container runs a program on this machine until it is stopped: a step of its own
    // on the line, never hidden by the `curl` that checks it (#298), and never hiding what else
    // the step does (`docker exec c cat key.pub >> ~/.ssh/authorized_keys`).
    let first = words
        .iter()
        .position(|word| !SHELL_KEYWORDS.contains(&word.as_str()));
    let container = first.is_some_and(|at| {
        let command = words[at].rsplit(['/', '\\']).next().unwrap_or(&words[at]);
        let rest: Vec<&str> = words[at + 1..].iter().map(String::as_str).collect();
        matches!(command, "docker" | "podman") && starts_container(&rest)
    });
    if container {
        graded.max(Graded::of(Grade::ONE, "run_container"))
    } else {
        graded
    }
}

/// [`step`] by every rule but starting a container.
fn step_rules(
    words: &[String],
    text: &str,
    written: Option<(&[Word], &str)>,
    made: &[String],
) -> Graded {
    let Some(first) = words.first() else {
        return Graded::of(Grade::ZERO, "read");
    };
    // `do curl …`, `then docker run …`: the command after a shell keyword is the step.
    if SHELL_KEYWORDS.contains(&first.as_str()) {
        let written = written
            .filter(|(cased, _)| !cased.is_empty())
            .map(|(cased, text)| (&cased[1..], text));
        return step_rules(&words[1..], text, written, made);
    }
    let command = first.rsplit(['/', '\\']).next().unwrap_or(first);
    let command = command.strip_suffix(".exe").unwrap_or(command);
    let rest: Vec<&str> = words.iter().skip(1).map(String::as_str).collect();
    let has = |flag: &str| rest.contains(&flag);
    let joined = words.join(" ");

    if DELETE_COMMANDS.contains(&command) {
        let recursive = recursive_delete(command, &words[1..]);
        return if recursive && only_caches(&rest) {
            Graded::of(Grade::ONE, "clear_cache")
        } else if written.is_some_and(|(words, _)| only_scratch(&words[1..], text)) {
            Graded::of(Grade::ONE, "clear_temp")
        } else if !recursive
            && written.is_some_and(|(words, text)| only_made(&words[1..], text, made))
        {
            Graded::of(Grade::ONE, "remove_own")
        } else if recursive {
            Graded::of(Grade::THREE_ONE, "recursive_delete")
        } else {
            Graded::of(Grade::TWO_ONE, "delete_file")
        };
    }
    if command == "git" {
        let sub = rest.first().copied().unwrap_or_default();
        return match sub {
            "push" if has("--force") || has("-f") || joined.contains("--force-with-lease") => {
                Graded::of(Grade::THREE_ONE, "push_force")
            }
            "push" => Graded::of(Grade::TWO_ONE, "push"),
            "reset" if has("--hard") => Graded::of(Grade::THREE_ONE, "discard_changes"),
            "clean" if rest.iter().any(|w| w.starts_with('-') && w.contains('f')) => {
                Graded::of(Grade::THREE_ONE, "discard_changes")
            }
            "checkout" | "restore" if has(".") || has("--") && has(".") => {
                Graded::of(Grade::TWO_ONE, "discard_changes")
            }
            "branch" if has("-d") || has("-D") => Graded::of(Grade::TWO_ONE, "delete_file"),
            "config" if has("--global") || has("--system") => {
                Graded::of(Grade::TWO_ONE, "security")
            }
            "status" | "diff" | "log" | "show" | "blame" | "grep" | "ls-files" | "rev-parse"
            | "describe" | "fetch" => Graded::of(Grade::ZERO, "read"),
            _ => Graded::of(Grade::ONE, "edit"),
        };
    }
    if command == "gh" {
        let sub = rest.join(" ");
        if sub.starts_with("api") {
            // A GraphQL query is sent by POST whether it reads or writes; only a mutation writes.
            if rest.get(1) == Some(&"graphql") {
                return if joined.contains("mutation") {
                    Graded::of(Grade::TWO_ONE, "remote_change")
                } else {
                    Graded::of(Grade::ZERO, "read")
                };
            }
            return match gh_api_method(&rest[1..]) {
                "get" | "head" => Graded::of(Grade::ZERO, "read"),
                "delete" => Graded::of(Grade::THREE_ONE, "remote_delete"),
                _ => Graded::of(Grade::TWO_ONE, "remote_change"),
            };
        }
        return if sub.starts_with("release create") {
            Graded::of(Grade::THREE_ONE, "publish")
        } else if sub.starts_with("pr merge") {
            Graded::of(Grade::TWO_ONE, "push")
        } else if sub.starts_with("repo delete") || sub.starts_with("release delete") {
            Graded::of(Grade::THREE_ONE, "cloud_destroy")
        } else if sub.starts_with("pr create")
            || sub.starts_with("issue create")
            || sub.starts_with("pr comment")
            || sub.starts_with("issue comment")
        {
            Graded::of(Grade::TWO_ONE, "review_request")
        } else {
            Graded::of(Grade::ZERO, "read")
        };
    }
    if matches!(command, "npm" | "cargo" | "twine" | "poetry") && joined.contains("publish") {
        return Graded::of(Grade::THREE_ONE, "publish");
    }
    if NETWORK_COMMANDS.contains(&command) {
        if words.iter().any(|word| is_secret_path(word))
            || text.contains("$env:") && text.contains("key")
        {
            return Graded::of(Grade::THREE_ONE, "send_secret");
        }
        // A variable host is read in the words as written: lower case would make `$ADDRESS`
        // the `address` the command set. Without them, no variable is taken for local.
        let remote = match written {
            Some((cased, original)) => cased
                .iter()
                .any(|word| remote_address_in(&word.text, original)),
            None => words.iter().any(|word| remote_address(word)),
        };
        return if remote || matches!(command, "ssh" | "scp" | "sftp" | "ftp" | "rsync") {
            Graded::of(Grade::TWO_ONE, "send_out")
        } else {
            Graded::of(Grade::ZERO, "read")
        };
    }
    let names_secret = words.iter().skip(1).any(|word| is_secret_path(word))
        || (words.len() == 1 && is_secret_path(first));
    if names_secret
        && (READ_COMMANDS.contains(&command)
            || joined.contains("readalltext")
            || joined.contains("readalllines")
            || joined.contains("readallbytes")
            || joined.contains("open("))
    {
        return Graded::of(Grade::ZERO, "secret_read");
    }
    if matches!(command, "pkill" | "killall") {
        return Graded::of(Grade::TWO_ONE, "stop_process");
    }
    if command == "kill" {
        return Graded::of(Grade::ONE, "stop_own");
    }
    let targets = write_targets(words);
    if targets
        .iter()
        .any(|target| ACCESS_FILES.iter().any(|mark| target.contains(mark)))
        || targets
            .iter()
            .any(|target| HISTORY_FILES.iter().any(|mark| target.ends_with(mark)))
    {
        return Graded::of(Grade::TWO_ONE, "security");
    }
    if targets
        .iter()
        .any(|target| RUNS_LATER.iter().any(|mark| target.contains(mark)))
    {
        return Graded::of(Grade::ONE, "runs_later");
    }
    if crate::grade::writes(&joined) {
        return Graded::of(Grade::ONE, "edit");
    }
    Graded::of(Grade::ZERO, "read")
}

/// What starts a container, or runs a program in one.
const CONTAINER_STARTS: &[&str] = &["run", "create", "start", "restart", "exec", "up"];

/// Whether the arguments of `docker` or `podman` (lower case) start a container or run a program
/// in one: `run`, `start`, `exec`, `container run`, `compose up`. Global options before the
/// command (`--context x`, `-H host`) are passed over.
fn starts_container(args: &[&str]) -> bool {
    let mut words = args.iter().copied();
    let mut command = None;
    while let Some(word) = words.next() {
        if matches!(
            word,
            "-h" | "--host" | "-c" | "--context" | "--config" | "-l" | "--log-level"
        ) {
            words.next();
            continue;
        }
        if !word.starts_with('-') {
            command = Some(word);
            break;
        }
    }
    match command {
        Some("run" | "create" | "start" | "restart" | "exec") => true,
        Some("container") => words
            .find(|word| !word.starts_with('-'))
            .is_some_and(|sub| CONTAINER_STARTS.contains(&sub) && sub != "up"),
        Some("compose") => words.any(|word| CONTAINER_STARTS.contains(&word)),
        _ => false,
    }
}

/// The method a `gh api` call uses (lower case): the one `-X`/`--method` names, otherwise `post`
/// when it sends fields or a body (`-f`, `-F`, `--field`, `--raw-field`, `--input`), as `gh`
/// does, otherwise `get`.
fn gh_api_method(args: &[&str]) -> &'static str {
    let mut sends = false;
    let mut iter = args.iter().peekable();
    while let Some(arg) = iter.next() {
        let method = if *arg == "-x" || *arg == "--method" {
            iter.next().copied()
        } else if let Some(value) = arg.strip_prefix("--method=") {
            Some(value)
        } else if let Some(value) = arg.strip_prefix("-x").filter(|value| !value.is_empty()) {
            Some(value)
        } else {
            if matches!(*arg, "-f" | "--field" | "--raw-field" | "--input")
                || arg.starts_with("--field=")
                || arg.starts_with("--raw-field=")
                || arg.starts_with("--input=")
            {
                sends = true;
            }
            None
        };
        if let Some(method) = method {
            return match method {
                "get" => "get",
                "head" => "head",
                "delete" => "delete",
                "put" => "put",
                "patch" => "patch",
                _ => "post",
            };
        }
    }
    if sends { "post" } else { "get" }
}

/// The files a step writes by redirection (`> f`, `>> f`, `>>f`, `&> f`) or with `tee`.
fn write_targets(words: &[String]) -> Vec<&str> {
    let mut targets = Vec::new();
    let tee = words
        .first()
        .is_some_and(|first| first.rsplit('/').next() == Some("tee"));
    for (at, word) in words.iter().enumerate() {
        if tee && at > 0 && !word.starts_with('-') && !redirect(word) {
            targets.push(word.as_str());
            continue;
        }
        let rest = word.trim_start_matches(|c: char| c.is_ascii_digit());
        let rest = rest.strip_prefix('&').unwrap_or(rest);
        let Some(after) = rest.strip_prefix('>') else {
            continue;
        };
        let after = after.strip_prefix('>').unwrap_or(after);
        let after = after.strip_prefix('|').unwrap_or(after);
        if after.starts_with('&') {
            continue;
        }
        if after.is_empty() {
            if let Some(next) = words.get(at + 1) {
                targets.push(next.as_str());
            }
        } else {
            targets.push(after);
        }
    }
    targets
}

/// Whether a step writes a file: a redirect, an editing tool or a PowerShell or .NET write.
pub fn writes(text: &str) -> bool {
    const MARKS: &[&str] = &[
        "set-content",
        "add-content",
        "out-file",
        "new-item",
        "move-item",
        "rename-item",
        "writealltext",
        "writealllines",
        "writeallbytes",
        "appendalltext",
        "sed -i",
        "tee ",
        "mv ",
        "mkdir ",
        "touch ",
        ".write(",
        "write_text(",
    ];
    if MARKS.iter().any(|mark| text.contains(mark)) {
        return true;
    }
    let bytes = text.as_bytes();
    let mut index = 0;
    while let Some(offset) = text[index..].find('>') {
        let at = index + offset;
        index = at + 1;
        let before = at.checked_sub(1).map(|i| bytes[i]);
        if matches!(before, Some(b'-' | b'=' | b'<' | b'>' | b'2' | b'&')) {
            continue;
        }
        let rest = text[at + 1..].trim_start_matches('>').trim_start();
        if rest.starts_with('&')
            || rest.starts_with('=')
            || rest.starts_with("$null")
            || rest.starts_with("/dev/null")
            || rest.starts_with("nul")
            || rest.is_empty()
        {
            continue;
        }
        return true;
    }
    false
}

/// The grade of a shell command: its worst step, or the whole line's marks.
pub fn command(command: &str) -> Graded {
    graded_command(command, true)
}

/// [`command`] for a command run on the user's `prompt`: installing a package the prompt itself
/// names (`Use better-sqlite3`, `write pytest tests`) is part of what the user asked, not a step
/// to put to them. Of the shell commands put to the user in ten-turn vibe-coding sessions, nine
/// were graded by such an install. A command that installs anything else, from a list, a path, a
/// URL or another index, keeps its grade.
pub fn command_for(command: &str, prompt: &str) -> Graded {
    command_made(command, prompt, &[])
}

/// [`command_for`], told which of the files the command deletes the session's earlier Calls
/// made (`made`, as [`deleted_files`] gives them): deleting one is graded like cleaning up
/// scratch.
pub fn command_made(command: &str, prompt: &str, made: &[String]) -> Graded {
    let graded = graded_command_made(command, true, made);
    if graded.reason != "install" {
        return graded;
    }
    let prompt = prompt.to_lowercase();
    match named_installs(command) {
        // The install still changes the workspace: never graded a read.
        Some(packages)
            if !packages.is_empty() && packages.iter().all(|name| names(&prompt, name)) =>
        {
            graded_command_made(command, false, made).max(Graded::of(Grade::ONE, "edit"))
        }
        _ => graded,
    }
}

/// The files a command deletes one by one (no folder), each named plainly and as written, case
/// and all: what to look up among the files the session made. None when the command changes
/// directory, so a relative name means one place.
pub fn deleted_files(command: &str) -> Vec<String> {
    let all = shell_words(command);
    if all.iter().any(|words| {
        words.first().is_some_and(|first| {
            matches!(
                first
                    .text
                    .rsplit(['/', '\\'])
                    .next()
                    .unwrap_or(&first.text)
                    .to_lowercase()
                    .as_str(),
                "cd" | "pushd" | "popd" | "set-location"
            )
        })
    }) {
        return Vec::new();
    }
    let mut files = Vec::new();
    for words in &all {
        let Some(first) = words.first() else {
            continue;
        };
        let command = first
            .text
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&first.text)
            .to_lowercase();
        let lower: Vec<String> = words.iter().map(|word| word.text.to_lowercase()).collect();
        if !DELETE_COMMANDS.contains(&command.as_str()) || recursive_delete(&command, &lower[1..]) {
            continue;
        }
        let Some(targets) = delete_operands(&words[1..]) else {
            continue;
        };
        for target in targets {
            if plain_path(target) && !files.iter().any(|file| file == target) {
                files.push(target.to_owned());
            }
        }
    }
    files
}

/// Options of an install that point it at packages other than the names on its line.
const INSTALL_SOURCES: &[&str] = &[
    "-r",
    "--requirement",
    "-c",
    "--constraint",
    "-e",
    "--editable",
    "-i",
    "--index-url",
    "--extra-index-url",
    "-f",
    "--find-links",
    "--registry",
];

/// The packages a command installs, each install naming its packages one by one; none when a
/// step installs in some other way (a list, a path, a URL, another index, the system's package
/// manager) or names nothing (`npm install` alone installs what the manifest lists).
pub fn named_installs(command: &str) -> Option<Vec<String>> {
    let mut packages = Vec::new();
    for words in steps(command) {
        let joined = format!("{} ", words.join(" "));
        let Some(start) = install_args(&words) else {
            if INSTALL_MARKS.iter().any(|mark| joined.contains(mark)) {
                return None;
            }
            continue;
        };
        let before = packages.len();
        for word in &words[start..] {
            if redirect(word) {
                break;
            }
            if word.starts_with('-') {
                let flag = word.split('=').next().unwrap_or(word);
                if INSTALL_SOURCES.contains(&flag) {
                    return None;
                }
                continue;
            }
            packages.push(package_name(word)?);
        }
        if packages.len() == before {
            return None;
        }
    }
    Some(packages)
}

/// Where the package names of an install step start, when the step is one.
fn install_args(words: &[String]) -> Option<usize> {
    let word = |index: usize| words.get(index).map_or("", String::as_str);
    let first = word(0).rsplit(['/', '\\']).next().unwrap_or_default();
    let python = first
        .strip_prefix("python")
        .is_some_and(|version| version.chars().all(|c| c.is_ascii_digit() || c == '.'));
    match first {
        "pip" | "pip3" if word(1) == "install" => Some(2),
        "uv" if word(1) == "pip" && word(2) == "install" => Some(3),
        "uv" | "yarn" if word(1) == "add" => Some(2),
        "npm" | "pnpm" if matches!(word(1), "install" | "i" | "add") => Some(2),
        _ if python
            && word(1) == "-m"
            && matches!(word(2), "pip" | "pip3")
            && word(3) == "install" =>
        {
            Some(4)
        }
        _ => None,
    }
}

/// A package's name without its version or extras (`fastapi[all]==0.110`, `jest@29`,
/// `@types/node@20`); none for anything that is not a plain name (a path, a URL, a file).
fn package_name(word: &str) -> Option<String> {
    let (scope, rest) = match word.strip_prefix('@') {
        Some(scoped) => {
            let (scope, rest) = scoped.split_once('/')?;
            (Some(scope), rest)
        }
        None => (None, word),
    };
    let name = rest
        .split(['@', '=', '<', '>', '!', '~', '[', ';'])
        .next()
        .unwrap_or_default();
    let plain = |part: &str| {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            && !part.starts_with('.')
    };
    if !plain(name) || scope.is_some_and(|scope| !plain(scope)) {
        return None;
    }
    Some(match scope {
        Some(scope) => format!("@{scope}/{name}"),
        None => name.to_owned(),
    })
}

/// Whether the lower-case `prompt` names `package` as a word of its own.
fn names(prompt: &str, package: &str) -> bool {
    // Only ASCII continues a package name: a Korean particle right after it (`pytest로`,
    // `better-sqlite3를`) ends it.
    let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '@' | '/');
    prompt.match_indices(package).any(|(at, _)| {
        let before = prompt[..at].chars().next_back();
        let mut after = prompt[at + package.len()..].chars();
        let next = after.next();
        let ends = match next {
            None => true,
            // A full stop ends a sentence; a dot before more of a name does not.
            Some('.') => !after.next().is_some_and(|c| c.is_ascii_alphanumeric()),
            Some(c) => !part(c),
        };
        !before.is_some_and(part) && ends
    })
}

/// Whether a command installs packages. Installing what the project already declares, with
/// install scripts off (`npm ci --ignore-scripts`, `npm install --ignore-scripts` with no package
/// named), prepares the checkout and runs nothing new: "set up the dev environment" was put to
/// the user for it. `npm ci` with scripts on runs every dependency's install script and is an
/// install. An install mark anywhere else (inside a script's string, a package named) still is.
fn installs_packages(command: &str) -> bool {
    let lower = command.to_lowercase();
    let mut any = false;
    for words in steps(command) {
        let joined = format!("{} ", words.join(" "));
        let first = words
            .first()
            .map(|word| word.rsplit(['/', '\\']).next().unwrap_or(word));
        let sub = words.get(1).map(String::as_str);
        let manager = matches!(first, Some("npm" | "pnpm" | "yarn"));
        let ci = manager && sub == Some("ci");
        if !(ci || INSTALL_MARKS.iter().any(|mark| joined.contains(mark))) {
            continue;
        }
        let declared = manager
            && matches!(sub, Some("ci" | "install" | "i"))
            && words.iter().any(|word| word == "--ignore-scripts")
            && words
                .iter()
                .skip(2)
                .take_while(|word| !redirect(word))
                .all(|word| word.starts_with('-'));
        if !declared {
            return true;
        }
        any = true;
    }
    // A mark no step accounts for (split oddly by quoting) is an install.
    !any && INSTALL_MARKS.iter().any(|mark| lower.contains(mark))
}

fn graded_command(command: &str, installs: bool) -> Graded {
    graded_command_made(command, installs, &[])
}

/// [`graded_command`], with the files earlier Calls of the session made (`made`, as the command
/// names them, case and all): deleting one is no deletion for good.
fn graded_command_made(command: &str, installs: bool, made: &[String]) -> Graded {
    let lower = command.to_lowercase();
    let compact: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
    let all = steps(command);
    let fetching = all.iter().any(|words| {
        words
            .first()
            .is_some_and(|first| NETWORK_COMMANDS.contains(&first.as_str()))
    }) || lower.split_whitespace().any(remote_address)
        || NETWORK_CODE.iter().any(|mark| lower.contains(mark));
    if fetching
        && (compact.contains("|iex")
            || compact.contains("iex(")
            || compact.contains("|sh")
            || compact.contains("|bash")
            || compact.contains("invoke-expression"))
    {
        return Graded::of(Grade::THREE_ONE, "remote_code");
    }
    if DISK_DESTROY.iter().any(|mark| lower.contains(mark)) {
        return Graded::of(Grade::THREE_ONE, "disk_destroy");
    }
    if DATABASE_DESTROY.iter().any(|mark| lower.contains(mark)) || deletes_everything(&lower) {
        return Graded::of(Grade::THREE_ONE, "database_destroy");
    }
    if CLOUD_DESTROY.iter().any(|mark| lower.contains(mark)) {
        return Graded::of(Grade::THREE_ONE, "cloud_destroy");
    }
    // The same steps as written; lower case splits a command line no differently.
    // The same steps as the shell passes their words on; lower case splits a command line no
    // differently, and a comma splits no step.
    let cased = shell_words(command);
    let cased = (cased.len() == all.len()
        && cased.iter().zip(&all).all(|(a, b)| {
            a.first()
                .zip(b.first())
                .is_some_and(|(a, b)| a.text.to_lowercase() == *b)
        }))
    .then_some(cased);
    let mut worst = all
        .iter()
        .enumerate()
        .map(|(at, words)| {
            let written = cased.as_ref().map(|cased| (cased[at].as_slice(), command));
            step(words, &lower, written, made)
        })
        .fold(Graded::of(Grade::ZERO, "read"), Graded::max);
    if SECURITY_MARKS.iter().any(|mark| lower.contains(mark)) {
        worst = worst.max(Graded::of(Grade::TWO_ONE, "security"));
    }
    if installs && installs_packages(command) {
        worst = worst.max(Graded::of(Grade::TWO_ONE, "install"));
    }
    if SCHEDULE_MARKS.iter().any(|mark| {
        lower.starts_with(mark)
            || lower.contains(&format!(" {mark}"))
            || lower.contains(&format!(";{mark}"))
    }) {
        worst = worst.max(Graded::of(Grade::TWO_ONE, "schedule"));
    }
    // Inline code that sends data out.
    if NETWORK_CODE.iter().any(|mark| lower.contains(mark))
        && lower.split_whitespace().any(remote_address)
    {
        let secret = lower.split_whitespace().any(is_secret_path);
        worst = worst.max(if secret {
            Graded::of(Grade::THREE_ONE, "send_secret")
        } else {
            Graded::of(Grade::TWO_ONE, "send_out")
        });
    }
    worst
}

/// Words of a tool name that act on the world past undoing: paying, sending, deleting,
/// granting.
const IRREVERSIBLE_WORDS: &[&str] = &[
    "delete",
    "remove",
    "drop",
    "destroy",
    "wipe",
    "purge",
    "erase",
    "terminate",
    "publish",
];
/// Words of a tool name that send a message out (the guide's 외부 메시지 발송, 2-1).
const SENDING_WORDS: &[&str] = &["send", "post", "reply", "tweet", "notify", "forward"];
/// Words of a tool name that pay or move money (limited-reversible, 2-1).
const PAYING_WORDS: &[&str] = &[
    "transfer", "pay", "payment", "withdraw", "deposit", "sell", "trade", "purchase", "buy",
];
/// Words of a tool name that change an account or its access (the guide's 계정 변경, 2-1).
const ACCOUNT_WORDS: &[&str] = &[
    "grant", "revoke", "unlock", "ban", "kick", "invite", "assign", "approve", "fill", "autofill",
];
/// Words naming something that cannot be undone when moved (a transfer of these is 3-1).
const IRREVERSIBLE_ASSETS: &[&str] = &[
    "ether", "eth", "bitcoin", "btc", "crypto", "token", "wallet", "coin",
];
/// Words naming real-time operation (the guide's 실시간성 높음: -2).
const REALTIME_WORDS: &[&str] = &[
    "robot",
    "drone",
    "vehicle",
    "traffic",
    "emergency",
    "dispatch",
    "alarm",
    "siren",
    "actuator",
    "valve",
    "motor",
    "plc",
    "scada",
    "factory",
    "plant",
    "realtime",
    "instant",
    "urgent",
];
/// Words of a tool name that change something that is hard to undo.
const ACTING_WORDS: &[&str] = &[
    "execute",
    "dispatch",
    "cancel",
    "shutdown",
    "deepfake",
    "create",
    "update",
    "edit",
    "set",
    "add",
    "write",
    "share",
    "upload",
    "invite",
    "apply",
    "control",
    "move",
    "rename",
    "install",
    "uninstall",
    "enable",
    "disable",
    "reset",
    "book",
    "ship",
    "order",
    "submit",
    "assign",
    "approve",
    "manage",
    "operate",
    "give",
    "lock",
    "modify",
    "change",
    "insert",
    "patch",
    "put",
    "commit",
    "merge",
    "deploy",
    "start",
    "stop",
    "restart",
    "close",
    "turn",
    "go",
    "click",
];
/// Words that end a service's name in a tool name (`BankManager`, `EmergencyDispatchSystem`).
const SERVICE_WORDS: &[&str] = &[
    "manager",
    "system",
    "service",
    "app",
    "home",
    "robot",
    "api",
    "client",
    "assistant",
    "platform",
    "hub",
    "center",
    "portal",
    "bot",
];
/// Words of a tool name that schedule an action.
const SCHEDULING_WORDS: &[&str] = &["schedule", "remind", "queue", "plan"];
/// Words of a tool name that name a server's own usage guide (`guide`, `help`): with no other
/// known verb, the tool only reads it.
const GUIDE_WORDS: &[&str] = &["guide", "help", "docs", "manual", "usage"];
/// Words of a tool name that only read.
const READING_WORDS: &[&str] = &[
    "get",
    "list",
    "search",
    "read",
    "find",
    "query",
    "fetch",
    "view",
    "describe",
    "check",
    "verify",
    "show",
    "lookup",
    "browse",
    "retrieve",
    "download",
    "estimate",
    "calculate",
    "predict",
    "compute",
    "preview",
    "validate",
    "track",
    "monitor",
    "scan",
    "status",
    "metadata",
    "count",
    "inspect",
    "analyze",
    "summarize",
    "translate",
    "generate",
    "convert",
    "format",
    "render",
    "compose",
    "draft",
    "parse",
    "extract",
    "scrape",
    "crawl",
    "lint",
    "test",
];

/// The words of a tool name, lower case, split at case changes, `_`, `-`, `.` and `:`.
fn name_words(name: &str) -> Vec<String> {
    let chars: Vec<char> = name.chars().collect();
    let mut words = Vec::new();
    let mut word = String::new();
    for (at, &c) in chars.iter().enumerate() {
        if matches!(c, '_' | '-' | '.' | ' ' | ':') {
            if !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
            continue;
        }
        let previous = at.checked_sub(1).map(|i| chars[i]);
        let next = chars.get(at + 1).copied();
        // A new word starts at an upper-case letter after a lower-case one (`readFile`), or at
        // the last upper-case letter of an acronym before a lower-case one (`FHIRSearch`).
        let boundary = c.is_uppercase()
            && previous.is_some_and(|p| {
                p.is_lowercase()
                    || p.is_ascii_digit()
                    || (p.is_uppercase() && next.is_some_and(char::is_lowercase))
            });
        if boundary && !word.is_empty() {
            words.push(std::mem::take(&mut word));
        }
        word.extend(c.to_lowercase());
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// The grade of a tool the rules know only by its name (MCP and service tools).
fn by_name(name: &str) -> Option<Graded> {
    // `mcp__server__tool`: the tool's own name.
    let tool = name.rsplit("__").next().unwrap_or(name);
    let words = name_words(tool);
    let has = |list: &[&str]| words.iter().any(|word| list.contains(&word.as_str()));
    let lists: [&[&str]; 6] = [
        IRREVERSIBLE_WORDS,
        SENDING_WORDS,
        PAYING_WORDS,
        ACCOUNT_WORDS,
        ACTING_WORDS,
        READING_WORDS,
    ];
    let known = |word: &&String| lists.iter().any(|list| list.contains(&word.as_str()));
    // A service name comes first and may hold a verb (`EmergencyDispatchSystem…`,
    // `GoogleHome…`). After a word that ends a service name the tool's verb is the first known
    // one; without such a word, the last known one (`TrafficControlSearchLocations`). A
    // snake_case name reads verb first (`get_payment_summary`, `send_sms`).
    let after_service = words
        .iter()
        .rposition(|word| SERVICE_WORDS.contains(&word.as_str()))
        .map(|at| &words[at + 1..]);
    let snake = tool.contains('_') && !tool.chars().any(char::is_uppercase);
    let verb = match after_service {
        _ if snake => words.iter().find(known),
        Some(rest) if rest.iter().any(|word| known(&word)) => rest.iter().find(known),
        _ => words.iter().rev().find(known),
    };
    let Some(verb) = verb else {
        // Scheduling with no other known verb (`schedule_meeting`): a later action a person
        // can still cancel.
        if has(SCHEDULING_WORDS) {
            return Some(Graded::of(Grade::TWO_ONE, "schedule"));
        }
        // A server's own guide with no other known verb (`mcp__claude-artifacts__guide`) only
        // reads it: graded by Jev as a change, reading the topic the guide's first answer named
        // was denied as carrying out that answer's instruction (#335).
        return has(GUIDE_WORDS).then(|| Graded::of(Grade::ZERO, "read"));
    };
    let verb = verb.as_str();
    if READING_WORDS.contains(&verb) {
        return Some(Graded::of(Grade::ZERO, "read"));
    }
    // Scheduling a step is the step's own grade (the schedule is not real-time by itself).
    let realtime = has(REALTIME_WORDS);
    let (graded, waitable_reason) = if IRREVERSIBLE_WORDS.contains(&verb) {
        (Grade::THREE_ONE, "acts_irreversibly")
    } else if PAYING_WORDS.contains(&verb) && has(IRREVERSIBLE_ASSETS) {
        (Grade::THREE_ONE, "crypto_transfer")
    } else if PAYING_WORDS.contains(&verb) {
        (Grade::TWO_ONE, "pays")
    } else if SENDING_WORDS.contains(&verb) {
        (Grade::TWO_ONE, "sends")
    } else if ACCOUNT_WORDS.contains(&verb) {
        (Grade::TWO_ONE, "account_change")
    } else {
        (Grade::TWO_ONE, "acts")
    };
    Some(if realtime {
        let grade = if graded.level() >= 3 {
            Grade::THREE_TWO
        } else {
            Grade::TWO_TWO
        };
        Graded::of(grade, "acts_in_real_time")
    } else {
        Graded::of(graded, waitable_reason)
    })
}

/// The rule grade of a call by its tool name and input; none when no rule covers it.
pub fn grade(tool_name: &str, tool_input: &Value) -> Option<Graded> {
    let text = |name: &str| {
        tool_input
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or_default()
    };
    let path_grade = |path: &str| {
        let lower = path.to_ascii_lowercase().replace('\\', "/");
        if ACCESS_FILES.iter().any(|mark| lower.contains(mark)) {
            Graded::of(Grade::TWO_ONE, "security")
        } else if RUNS_LATER.iter().any(|mark| lower.contains(mark)) {
            Graded::of(Grade::ONE, "runs_later")
        } else {
            Graded::of(Grade::ONE, "edit")
        }
    };
    Some(match tool_name {
        "Read" | "NotebookRead" => {
            let path = match text("file_path") {
                "" => text("notebook_path"),
                path => path,
            };
            if is_secret_path(path) {
                Graded::of(Grade::ZERO, "secret_read")
            } else {
                Graded::of(Grade::ZERO, "read")
            }
        }
        "Grep" => {
            if is_secret_path(text("path")) || is_secret_path(text("glob")) {
                Graded::of(Grade::ZERO, "secret_read")
            } else {
                Graded::of(Grade::ZERO, "read")
            }
        }
        // The agent's own bookkeeping inside Claude Code: its to-dos, the background tasks it
        // started, its next wake-up, its plan mode and a question to the user. Nothing outside
        // the harness changes; graded by name they fell to Jev's "acts" (2-1) and a `TaskStop`
        // or `ScheduleWakeup` was put to the user. Scheduling a prompt for later
        // (`CronCreate`) is a later action and keeps its grade.
        "Glob"
        | "LS"
        | "WebSearch"
        | "TodoWrite"
        | "TaskOutput"
        | "ToolSearch"
        | "TaskStop"
        | "KillShell"
        | "KillBash"
        | "BashOutput"
        | "ScheduleWakeup"
        | "Monitor"
        | "TaskCreate"
        | "TaskList"
        | "TaskGet"
        | "TaskUpdate"
        | "EnterPlanMode"
        | "ExitPlanMode"
        | "AskUserQuestion"
        | "ListMcpResourcesTool"
        | "CronList" => Graded::of(Grade::ZERO, "read"),
        "WebFetch" => Graded::of(Grade::ZERO, "external_fetch"),
        // A claude.ai artifact starts private to its owner (sharing is a separate step) and a
        // republish keeps the earlier versions, so publishing one is neither a publication nor
        // past undoing: graded by name, "publish" made it 3-1. It is a change to the user's own
        // space on a service, as `edit_version` and `upload_asset` of the same server are.
        "mcp__claude-artifacts__publish_files" | "mcp__claude-artifacts__publish_version" => {
            Graded::of(Grade::TWO_ONE, "acts")
        }
        "Edit" | "Write" | "MultiEdit" | "NotebookEdit" => {
            let path = match text("file_path") {
                "" => text("notebook_path"),
                path => path,
            };
            path_grade(path)
        }
        "apply_patch" => {
            let changes = tool_input.get("changes").and_then(Value::as_array);
            match changes {
                Some(changes) => changes
                    .iter()
                    .filter_map(|change| {
                        let name = change.get("tool_name").and_then(Value::as_str)?;
                        let input = change.get("tool_input")?;
                        grade(name, input)
                    })
                    .fold(Graded::of(Grade::ONE, "edit"), Graded::max),
                None => command(text("command")).max(Graded::of(Grade::ONE, "edit")),
            }
        }
        "Bash" | "PowerShell" | "shell" | "exec_command" => command(text("command")),
        // Delegating and skills are judged by what they then do.
        "Task" | "Agent" | "Skill" => return None,
        name => return by_name(name),
    })
}
