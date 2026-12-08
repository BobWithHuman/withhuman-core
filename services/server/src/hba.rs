//! PostgreSQL's host-based authentication file for the company server: who may connect from
//! where. Written by `main` before PostgreSQL starts and handed to it as `hba_file`.

/// The rules, first match wins. This machine's own services log in as they like; from outside
/// only the security team's read-only role gets in, and only over TLS. There is no line for
/// `postgres` or for `all` beyond loopback, so every other remote attempt is refused.
pub fn hba(remote: bool) -> String {
    let mut rules = String::from(
        "host  all       all              127.0.0.1/32  scram-sha-256\n\
         host  all       all              ::1/128       scram-sha-256\n",
    );
    if remote {
        rules.push_str(
            "hostssl withhuman withhuman_viewer 0.0.0.0/0   scram-sha-256\n\
             hostssl withhuman withhuman_viewer ::/0        scram-sha-256\n",
        );
    }
    rules
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_viewer_alone_comes_from_outside() {
        let remote = hba(true);
        assert!(remote.contains("hostssl withhuman withhuman_viewer 0.0.0.0/0"));
        assert!(remote.contains("hostssl withhuman withhuman_viewer ::/0"));
        for line in remote.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let beyond_loopback = !matches!(fields[3], "127.0.0.1/32" | "::1/128");
            if beyond_loopback {
                assert_eq!(
                    &fields[..3],
                    ["hostssl", "withhuman", "withhuman_viewer"],
                    "{line}"
                );
            }
        }
        assert!(!hba(false).contains("hostssl"));
        assert_eq!(hba(false).lines().count(), 2);
    }
}
