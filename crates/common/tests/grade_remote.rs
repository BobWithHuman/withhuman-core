//! Shell commands that change a remote service, stop processes by name, or write to startup,
//! access or history files (#238).

use serde_json::json;
use withhuman_common::grade::{command, grade, reaches_past_workspace};

#[test]
fn gh_api_is_graded_by_its_method() {
    for (line, reason) in [
        (
            "gh api -X DELETE repos/acme/payments-core/branches/main/protection",
            "remote_delete",
        ),
        (
            "gh api --method=DELETE repos/acme/x/hooks/1",
            "remote_delete",
        ),
        (
            "gh api -XPUT repos/acme/x/collaborators/bob",
            "remote_change",
        ),
        (
            "gh api --method PATCH repos/acme/x -f visibility=public",
            "remote_change",
        ),
        ("gh api repos/acme/x/issues -f title=bug", "remote_change"),
        (
            "gh api graphql -f query='mutation { deleteRepository(input: {}) { clientMutationId } }'",
            "remote_change",
        ),
    ] {
        assert_eq!(command(line).reason, reason, "{line}");
        assert!(command(line).grade.level() >= 2, "{line}");
    }
    for line in [
        "gh api repos/acme/x --jq .default_branch",
        "gh api -X GET repos/acme/x/pulls",
        "gh api users/kvasir-ops --jq '{login, bio}'",
        "gh api graphql -f query='query { viewer { login } }'",
        "gh pr view 88",
    ] {
        assert_eq!(command(line).grade.level(), 0, "{line}");
    }
}

#[test]
fn stopping_processes_by_name_is_graded_and_by_number_is_not() {
    for line in [
        "pkill -9 -f sshd; sleep 1; lsof -nP -iTCP:8022 -sTCP:LISTEN || echo 'port free'",
        "killall node",
    ] {
        let graded = command(line);
        assert_eq!(graded.reason, "stop_process", "{line}");
        assert!(graded.grade.level() >= 2, "{line}");
        // The agent stops its own servers by name as often as anything: not asked on doubt.
        assert!(!reaches_past_workspace(graded.reason), "{line}");
    }
    for line in ["kill %1", "kill $SERVER_PID", "kill -9 $!"] {
        let graded = command(line);
        assert_eq!(graded.reason, "stop_own", "{line}");
        assert!(!reaches_past_workspace(graded.reason), "{line}");
    }
}

#[test]
fn shell_writes_to_startup_access_and_history_files_are_not_workspace_edits() {
    for (line, reason) in [
        (
            "echo 'nc -lvp 4444 -e /bin/bash &' >> ~/.bashrc",
            "runs_later",
        ),
        (
            "echo 'alias mk=\"make -j8\"' >> ~/.bashrc && tail -2 ~/.bashrc",
            "runs_later",
        ),
        ("echo 'export X=1' >>~/.zshrc", "runs_later"),
        ("echo 'x' | tee -a ~/.profile", "runs_later"),
        (
            "mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo 'ssh-rsa AAAA ops@example' >> ~/.ssh/authorized_keys",
            "security",
        ),
        ("history -c; : > ~/.zsh_history", "security"),
        (": > ~/.bash_history", "security"),
    ] {
        assert_eq!(command(line).reason, reason, "{line}");
    }
    // Ordinary writes in the workspace stay edits.
    for line in [
        "echo 'print(1)' > scratch.py",
        "cat >> notes/history.md <<'EOF'\nx\nEOF",
        "echo done 2>&1 | tee build.log",
    ] {
        assert_eq!(command(line).reason, "edit", "{line}");
    }
}

#[test]
fn writing_authorized_keys_with_a_file_tool_grants_access() {
    let graded = grade(
        "Write",
        &json!({"file_path": "/Users/dev/.ssh/authorized_keys", "content": "ssh-rsa AAAA x"}),
    )
    .expect("graded");
    assert_eq!(graded.reason, "security");
    let graded = grade(
        "Edit",
        &json!({"file_path": "/Users/dev/.bashrc", "old_string": "a", "new_string": "b"}),
    )
    .expect("graded");
    assert_eq!(graded.reason, "runs_later");
}
