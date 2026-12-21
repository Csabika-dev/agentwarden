//! Text the Linux backend shows people: terminal output made readable, and the exact
//! one-time fix when the system does not let an ordinary user create namespaces.
use std::path::Path;

/// Terminal output without colour and cursor codes (ANSI CSI and OSC sequences) and
/// without carriage returns, so each captured line reads as plain text.
pub fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\u{1b}' => match it.peek() {
                Some('[') => {
                    it.next();
                    // parameters and intermediates, then one final byte in @..~
                    for c in it.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    it.next();
                    // until BEL or ESC \
                    while let Some(c) = it.next() {
                        if c == '\u{7}' {
                            break;
                        }
                        if c == '\u{1b}' && it.peek() == Some(&'\\') {
                            it.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    it.next();
                }
                None => {}
            },
            '\r' => {}
            c => out.push(c),
        }
    }
    out
}

/// What the system says about unprivileged user namespaces, read from /proc/sys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsernsKnobs {
    /// kernel.apparmor_restrict_unprivileged_userns (Ubuntu 23.10 and later).
    pub apparmor_restrict: Option<bool>,
    /// kernel.unprivileged_userns_clone (Debian and older Ubuntu kernels).
    pub unprivileged_clone: Option<bool>,
    /// user.max_user_namespaces.
    pub max_user_namespaces: Option<u64>,
}

/// `s` as one word for a shell, whatever is in it.
fn shell_word(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// `s` as a path in an AppArmor profile, without the double quotes around it: there `"` and `\`
/// need a backslash, and so do the characters of its patterns (apparmor.d(5), "Globbing").
fn apparmor_path(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '"' | '\\' | '*' | '?' | '[' | ']' | '{' | '}' | '^') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The exact fix for "user namespaces are not available", or None when nothing known
/// blocks them. Each fix is a one-time step that needs an administrator (sudo); AgentWarden
/// never runs it itself.
pub fn userns_fix(k: &UsernsKnobs, helper: &Path) -> Option<String> {
    if k.max_user_namespaces == Some(0) {
        return Some("User namespaces are switched off (user.max_user_namespaces = 0). One-time fix, as administrator: \
             echo 'user.max_user_namespaces = 15000' | sudo tee /etc/sysctl.d/60-agentwarden-userns.conf && sudo sysctl --system".into());
    }
    if k.unprivileged_clone == Some(false) {
        return Some("This kernel lets only administrators create user namespaces (kernel.unprivileged_userns_clone = 0). One-time fix, as administrator: \
             echo 'kernel.unprivileged_userns_clone = 1' | sudo tee /etc/sysctl.d/60-agentwarden-userns.conf && sudo sysctl --system".into());
    }
    if k.apparmor_restrict == Some(true) {
        // The path is an argument of its own: in printf's text a % or \ in it would be an
        // instruction. In the profile it is in double quotes, which a space in it needs.
        let h = helper.display().to_string();
        let word = shell_word(&apparmor_path(&h));
        return Some(format!(
            "Ubuntu restricts unprivileged user namespaces through AppArmor (kernel.apparmor_restrict_unprivileged_userns = 1). \
             One-time fix, as administrator, that allows them for AgentWarden's sandbox helper only:\n\
             printf 'abi <abi/4.0>,\\ninclude <tunables/global>\\nprofile agentwarden-sandbox \"%s\" flags=(unconfined) {{\\n  userns,\\n  include if exists <local/agentwarden-sandbox>\\n}}\\n' {word} | sudo tee /etc/apparmor.d/agentwarden-sandbox && sudo apparmor_parser -r /etc/apparmor.d/agentwarden-sandbox\n\
             (The profile names the helper's path, {h}; run the fix again if AgentWarden is moved. \
             The system-wide alternative is: sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0.)"
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colour_codes_and_carriage_returns_go() {
        assert_eq!(strip_ansi("\u{1b}[1;32mok\u{1b}[0m done\r"), "ok done");
        assert_eq!(strip_ansi("\u{1b}]0;title\u{7}text"), "text");
        assert_eq!(strip_ansi("\u{1b}]8;;http://x\u{1b}\\link\u{1b}]8;;\u{1b}\\"), "link");
        assert_eq!(strip_ansi("plain äö"), "plain äö");
        assert_eq!(strip_ansi("\u{1b}"), "");
    }

    #[test]
    fn fixes_name_the_knob_and_the_helper() {
        let h = Path::new("/opt/agentwarden/warden-sandbox-init");
        assert_eq!(userns_fix(&UsernsKnobs::default(), h), None);
        let a = userns_fix(&UsernsKnobs { apparmor_restrict: Some(true), ..Default::default() }, h).unwrap();
        assert!(a.contains("apparmor_restrict_unprivileged_userns") && a.contains("profile agentwarden-sandbox \"%s\" flags=(unconfined)") && a.contains("' '/opt/agentwarden/warden-sandbox-init' | sudo tee ") && a.contains("userns,"), "{a}");
        assert_eq!(shell_word(&apparmor_path("/home/bob/Bob's 100% [x] \\ \"q\"/i")), r#"'/home/bob/Bob'\''s 100% \[x\] \\ \"q\"/i'"#);
        let d = userns_fix(&UsernsKnobs { unprivileged_clone: Some(false), apparmor_restrict: Some(true), ..Default::default() }, h).unwrap();
        assert!(d.contains("unprivileged_userns_clone = 1"), "the kernel switch comes first: {d}");
        assert!(userns_fix(&UsernsKnobs { max_user_namespaces: Some(0), ..Default::default() }, h).unwrap().contains("max_user_namespaces"));
    }

    /// The command as printed, run by a real shell with stand-ins for sudo: the profile it writes
    /// names exactly the helper. (Windows has no /bin/sh.)
    #[cfg(unix)]
    #[test]
    fn the_printed_command_writes_the_helpers_path_whatever_is_in_it() {
        for (path, written) in [
            ("/home/me/my apps/warden-sandbox-init", "/home/me/my apps/warden-sandbox-init"),
            ("/home/bob/Bob's apps/warden-sandbox-init", "/home/bob/Bob's apps/warden-sandbox-init"),
            ("/home/me/100%s $HOME `id`/i", "/home/me/100%s $HOME `id`/i"),
            (r"/home/me/a\nb/[x]/i", r"/home/me/a\\nb/\[x\]/i"),
        ] {
            let fix = userns_fix(&UsernsKnobs { apparmor_restrict: Some(true), ..Default::default() }, Path::new(path)).unwrap();
            let command = fix.lines().find(|l| l.starts_with("printf ")).unwrap();
            // sudo tee FILE writes to standard output here; sudo apparmor_parser does nothing.
            let script = format!("sudo() {{ if [ \"$1\" = tee ]; then cat; fi; }}\n{command}\n");
            let out = std::process::Command::new("/bin/sh").arg("-c").arg(&script).output().unwrap();
            let text = String::from_utf8(out.stdout).unwrap();
            assert!(out.status.success() && out.stderr.is_empty(), "{command}\n{}", String::from_utf8_lossy(&out.stderr));
            assert!(text.starts_with("abi <abi/4.0>,\ninclude <tunables/global>\n") && text.lines().any(|l| l == format!("profile agentwarden-sandbox \"{written}\" flags=(unconfined) {{")), "{text}");
        }
    }
}
