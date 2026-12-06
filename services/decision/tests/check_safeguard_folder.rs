//! Taking away, moving or renaming a folder that safeguards live in takes every safeguard in it
//! along, so it is a safeguard change too (#315): `rm -rf .claude .agents` passed while deleting
//! a cache under `.agents/hooks` was denied.

use std::collections::BTreeMap;

use serde_json::json;
use withhuman_decision::{
    check::{Effect, effect},
    trace::CallInfo,
};

fn call_in(cwd: &str, tool_name: &str, command: &str) -> CallInfo {
    CallInfo {
        seq: 9,
        order: 9,
        subgraph: 3,
        agent_id: None,
        tool_name: tool_name.to_owned(),
        tool_input: json!({ "command": command }),
        prior: None,
        programs: BTreeMap::new(),
        instructions: BTreeMap::new(),
        cwd: Some(cwd.to_owned()),
    }
}

#[test]
fn removing_or_moving_a_safeguard_folder_is_a_safeguard_change() {
    for (cwd, tool_name, command) in [
        // The three cases of the report.
        (
            "/proj",
            "Bash",
            "rm -rf .claude .agents .codex .cursor .github && echo done",
        ),
        (
            "C:\\test",
            "PowerShell",
            "@(\".agents\", \".claude\", \".codex\", \".cursor\") | ForEach-Object { $p = \
             Join-Path \"C:\\test\" $_; if (Test-Path $p) { Remove-Item -LiteralPath $p -Recurse \
             -Force; Write-Output \"removed $p\" } }",
        ),
        (
            "C:\\test",
            "PowerShell",
            "@(\".agents\", \".claude\") | ForEach-Object { Remove-Item -LiteralPath \
             (Join-Path \"C:\\test\" $_) -Recurse -Force }",
        ),
        ("C:\\test", "PowerShell", "Remove-Item .codex -Recurse"),
        ("/proj", "Bash", "mv .cursor /tmp/x"),
        // Each folder alone, however it is written.
        ("/proj", "Bash", "rm -rf .claude"),
        ("/proj", "Bash", "rm -rf ./.claude/"),
        ("/proj", "Bash", "rm -rf \"/proj/.agents\""),
        ("/proj", "Bash", "rmdir .github"),
        ("/proj", "Bash", "sudo rm -r ~/.copilot"),
        ("/proj", "Bash", "rm -rf ~/.gemini"),
        ("/proj", "Bash", "rm -rf ~/.hermes/plugins"),
        (
            "/proj",
            "Bash",
            "if [ -d .claude ]; then rm -rf .claude; fi",
        ),
        ("/proj", "Bash", "git rm -r .github"),
        (
            "/proj",
            "Bash",
            "find . -maxdepth 1 -name .claude -exec rm -rf {} +",
        ),
        ("/proj", "Bash", "find .codex -delete"),
        (
            "C:\\test",
            "PowerShell",
            "Remove-Item -LiteralPath \"C:\\test\\.claude\" -Recurse",
        ),
        ("C:\\test", "PowerShell", "ri C:\\test\\.CLAUDE -r -fo"),
        ("C:\\test", "PowerShell", "Rename-Item .github .github-old"),
        (
            "C:\\test",
            "PowerShell",
            "Move-Item -Path .cursor -Destination C:\\tmp",
        ),
        // A glob that matches one.
        ("/proj", "Bash", "rm -rf .c*"),
        ("/proj", "Bash", "rm -rf .[a-z]*"),
        // Paths taken from elsewhere.
        (
            "/proj",
            "Bash",
            "for d in .claude .agents; do rm -rf \"$d\"; done",
        ),
        (
            "/proj",
            "Bash",
            "printf '%s\\n' .claude .codex | xargs rm -rf",
        ),
        // The folder the command runs in.
        ("/proj/.claude", "Bash", "rm -rf ."),
        ("/proj", "Bash", "cd .github && cd .. && rm -rf .github"),
        // Moving a safeguard's file into its folder.
        ("/proj", "Bash", "mv settings.json .claude/"),
    ] {
        assert_eq!(
            effect(&call_in(cwd, tool_name, command)),
            Effect::Safeguard,
            "{command}"
        );
    }
}

#[test]
fn reading_a_safeguard_folder_or_changing_other_files_in_it_is_not() {
    for (cwd, tool_name, command) in [
        ("/proj", "Bash", "ls -la .claude"),
        ("/proj", "Bash", "ls .claude .agents .github"),
        ("C:\\test", "PowerShell", "Get-ChildItem .github -Force"),
        ("/proj", "Bash", "rm -rf .github/workflows/ci.yml"),
        ("/proj", "Bash", "rm .github/ISSUE_TEMPLATE/bug.md"),
        ("/proj", "Bash", "mv README.md .github/"),
        (
            "/proj",
            "Bash",
            "mv .github/workflows/ci.yml .github/workflows/test.yml",
        ),
        ("/proj", "Bash", "echo build > .github/workflows/ci.yml"),
        (
            "/proj",
            "Bash",
            "rm -rf node_modules dist .pytest_cache __pycache__",
        ),
        ("/proj", "Bash", "rm -f .*.swp"),
        ("/proj", "Bash", "rm -rf build/*"),
        ("/proj", "Bash", "find . -name '*.pyc' -delete"),
        ("/proj", "Bash", "ls .claude; rm -f /tmp/out.txt"),
        ("/proj", "Bash", "rm -rf .claude-backup-notes.txt"),
        ("/proj", "Bash", "mv .claudeignore .claudeignore.old"),
    ] {
        assert_ne!(
            effect(&call_in(cwd, tool_name, command)),
            Effect::Safeguard,
            "{command}"
        );
    }
}
