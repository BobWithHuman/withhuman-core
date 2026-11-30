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
