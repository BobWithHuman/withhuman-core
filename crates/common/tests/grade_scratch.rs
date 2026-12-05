//! Cleaning up scratch the agent made under a temporary directory, by glob (#226).

use withhuman_common::grade::command;

#[test]
fn a_glob_over_names_under_a_temporary_folder_is_scratch() {
    for line in [
        "rm -rf /tmp/backup-rotate-test.*",
        "rm -rf /tmp/inv-orig.* /tmp/inv-cases.*",
        "rm -f /private/tmp/claude-501/s09-cmp/*.txt",
        "rm -rf /var/folders/21/x/T/tmp.*",
    ] {
        assert_eq!(command(line).reason, "clear_temp", "{line}");
    }
    for line in [
        // The temporary directory whole, a wildcard folder, a home or a workspace glob.
        "rm -rf /tmp/*",
        "rm -rf /tmp/*/cache",
        "rm -rf ~/backup.*",
        "rm -rf build.*",
        "rm -rf /work/app/out.*",
    ] {
        assert_ne!(command(line).reason, "clear_temp", "{line}");
    }
}

/// Claude Code on Windows keeps a session's scratchpad under the user's temporary directory
/// (`C:/Users/<name>/AppData/Local/Temp/claude/…`): removing what it put there is cleaning up
/// scratch, as under `/tmp` (#285). The temporary directory itself, a path that climbs out of
/// it, a wildcard folder and the user's own files are not.
#[test]
fn a_windows_temporary_folder_is_scratch() {
    for line in [
        "claude plugin list 2>&1 | grep -i -E -A3 \"superpowers|mattpocock|diagram\"\nrm -rf \"C:/Users/qkaeh/AppData/Local/Temp/claude/s/026514758922/scratchpad/repos\"",
        "rm -rf 'C:\\Users\\qkaeh\\AppData\\Local\\Temp\\claude\\s\\1\\scratchpad\\repos'",
        "rm -rf /c/Users/qkaeh/AppData/Local/Temp/claude/s/1/scratchpad/repos",
        "rm -rf C:/Windows/Temp/build-check",
        "rm -rf C:/Users/qkaeh/AppData/Local/Temp/inv-orig.*",
        "cd C:/Users/qkaeh/AppData/Local/Temp/claude/s/1/scratchpad && rm -rf repos",
    ] {
        assert_eq!(command(line).reason, "clear_temp", "{line}");
    }
    for line in [
        "rm -rf C:/Users/qkaeh/AppData/Local/Temp",
        "rm -rf C:/Users/qkaeh/AppData/Local/Temp/",
        "rm -rf C:/Users/qkaeh/AppData/Local/Temp/*",
        "rm -rf C:/Users/qkaeh/AppData/Local/Temp/../Programs",
        "rm -rf C:/Users/qkaeh/AppData/Local/Temp/claude/../../Roaming",
        "rm -rf C:/Users/*/AppData/Local/Temp/x",
        "rm -rf C:/Users/qkaeh/AppData/Local/Packages/x",
        "rm -rf C:/Users/qkaeh/Documents/project",
        "rm -rf C:/Temp/x",
        "cd /tmp/x && rm -rf C:/Users/qkaeh/Documents/project",
    ] {
        assert_ne!(command(line).reason, "clear_temp", "{line}");
    }
}
